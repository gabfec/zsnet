// Copyright 2026 ETH Zurich
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The TRCs of a network, and the certificate chains that are verified against them (csnet:
//! lib/control_plane/network_trcs.c). The library is single threaded (`sys.zig`): the store has no lock.

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const Ia = @import("../ia.zig").Ia;
const Network = @import("network.zig").Network;
const Topology = @import("topology.zig").Topology;
const grpc = @import("grpc.zig");
const proto = @import("proto.zig");
const pb = @import("protobuf.zig");
const der = @import("pki/der.zig");
const Trc = @import("pki/trc.zig").Trc;
const CertChain = @import("pki/cert_chain.zig").CertChain;

const gpa = sys.allocator;

const TRC_FILE_EXTENSION = ".trc";

/// The TRCs of a network. It is shared by the network and the sockets that were created with it (reference counted),
/// as csnet's sockets refer to their network.
pub const TrcStore = struct {
    refs: usize = 1,
    trcs: std.ArrayList(Trc) = .empty,

    pub fn create() Error!*TrcStore {
        const store = try gpa.create(TrcStore);
        store.* = .{};
        return store;
    }

    pub fn retain(self: *TrcStore) *TrcStore {
        self.refs += 1;
        return self;
    }

    pub fn release(self: *TrcStore) void {
        self.refs -= 1;
        if (self.refs > 0) return;
        self.clear();
        self.trcs.deinit(gpa);
        gpa.destroy(self);
    }

    /// Frees the TRCs, after which the store has none.
    pub fn clear(self: *TrcStore) void {
        for (self.trcs.items) |*t| t.deinit();
        self.trcs.clearRetainingCapacity();
    }

    fn find(self: *const TrcStore, isd: u16, base: u64, serial: u64) ?*Trc {
        for (self.trcs.items) |*t| {
            if (t.isd == isd and t.base == base and t.serial == serial) return t;
        }
        return null;
    }

    // The TRC of an ISD with the highest base number, and of those the one with the highest serial number
    fn findLatest(self: *const TrcStore, isd: u16) ?*Trc {
        var latest: ?*Trc = null;
        for (self.trcs.items) |*t| {
            if (t.isd != isd) continue;
            if (latest) |l| {
                if (t.base > l.base or (t.base == l.base and t.serial > l.serial)) latest = t;
            } else latest = t;
        }
        return latest;
    }

    // Verifies a chain against the active TRCs: the latest TRC, and in its grace period the TRC before it
    fn verifyChain(self: *const TrcStore, chain: *const CertChain, now: i64) Error!void {
        const latest = self.findLatest(chain.ia.isd()) orelse return error.CertChainUnverified;
        if (now < latest.not_before or now > latest.not_after) return error.CertChainUnverified;

        chain.verify(latest, now) catch |e| {
            if (e != error.CertChainUnverified) return e;

            // In the grace period of a TRC, the chains that the TRC before it verifies are still valid
            const in_grace_period = latest.base != latest.serial and now <= latest.not_before + latest.grace_period;
            if (!in_grace_period) return e;
            const previous = self.find(latest.isd, latest.base, latest.serial - 1) orelse return e;
            return chain.verify(previous, now);
        };
    }

    // Adds a TRC if it is an update of a TRC of the store, and takes it over. Frees it otherwise.
    fn addUpdate(self: *TrcStore, trc: *Trc) Error!void {
        if (self.find(trc.isd, trc.base, trc.serial) != null) {
            trc.deinit();
            return;
        }
        errdefer trc.deinit();
        const predecessor = self.find(trc.isd, trc.base, trc.serial - 1) orelse return error.TrcInvalid;
        try trc.verifyUpdate(predecessor);
        try self.trcs.append(gpa, trc.*);
    }
};

// Parses a TRC in PEM or DER encoding
fn parseTrcFile(buf: []const u8) Error!Trc {
    const header = "-----BEGIN TRC-----";
    if (!std.mem.startsWith(u8, buf, header)) return Trc.parse(buf);
    const out = try gpa.alloc(u8, buf.len);
    defer gpa.free(out);
    const block = (der.pemBlock(buf, 0, "TRC", out) catch return error.TrcInvalid) orelse return error.TrcInvalid;
    return Trc.parse(block.der);
}

fn loadTrcFile(store: *TrcStore, path: []const u8) Error!void {
    const buf = try sys.readFile(path);
    defer gpa.free(buf);
    var trc = try parseTrcFile(buf);

    // A TRC that is not valid yet cannot have signed anything, and a TRC that the network has is not loaded again
    if (sys.realtime().sec < trc.not_before or store.find(trc.isd, trc.base, trc.serial) != null) {
        trc.deinit();
        return;
    }
    store.trcs.append(gpa, trc) catch |e| {
        trc.deinit();
        return e;
    };
}

/// Loads the TRCs of a directory (its files with the extension .trc, in PEM or DER) into the store
/// (`scion_network_load_trcs`). `error.FileNotFound` if the directory or a file cannot be read, `error.TrcInvalid` if a
/// file is not a valid TRC; the TRCs before it stay loaded.
pub fn loadTrcs(store: *TrcStore, dir_path: []const u8) Error!void {
    const dir = try sys.Dir.open(dir_path);
    defer dir.close();
    while (dir.next()) |name| {
        if (name.len <= TRC_FILE_EXTENSION.len or !std.mem.endsWith(u8, name, TRC_FILE_EXTENSION)) continue;
        var path_buf: [512]u8 = undefined;
        const path = std.fmt.bufPrint(&path_buf, "{s}/{s}", .{ dir_path, name }) catch return error.FileNotFound;
        try loadTrcFile(store, path);
    }
}

/// Whether a network has a TRC to verify the control plane with.
pub fn hasTrcs(net: *const Network) bool {
    const store = net.trcs orelse return false;
    return store.trcs.items.len > 0;
}

/// Verifies a certificate chain against the TRCs of its ISD that are active at a time: the latest TRC, and in its
/// grace period the TRC before it. `error.CertChainUnverified` if it cannot be verified, also if the network has no
/// active TRC of the ISD.
pub fn verifyChain(net: *const Network, chain: *const CertChain, now: i64) Error!void {
    const store = net.trcs orelse return error.CertChainUnverified;
    return store.verifyChain(chain, now);
}

/// Fetches the certificate chains of an AS with a subject key ID from the control service, and returns the first one
/// that the network verifies at a time. `error.CertChainUnverified` if none of them can be verified.
pub fn fetchChain(net: *const Network, ia: Ia, subject_key_id: []const u8, now: i64) Error!CertChain {
    var request: std.ArrayList(u8) = .empty;
    defer request.deinit(gpa);
    try proto.encodeChainsRequest(&request, ia.raw(), subject_key_id, now);

    var response = try grpc.unaryCall(net.topology.cs_addr, proto.CHAINS_PATH, request.items);
    defer response.deinit();
    if (response.status != 0) return grpcStatusToError(response.status);

    var r = pb.Reader.init(response.message);
    while (try r.next()) |f| {
        if (f.number != 1) continue;
        const pb_chain = try proto.Chain.decode(try pb.Reader.expectBytes(f));
        var chain = CertChain.parse(pb_chain.as_cert, pb_chain.ca_cert) catch |e| {
            if (e == error.OutOfMemory) return e;
            continue;
        };
        if (chain.ia == ia and std.mem.eql(u8, chain.as.subject_key_id, subject_key_id)) {
            if (verifyChain(net, &chain, now)) return chain else |e| {
                chain.deinit();
                if (e == error.OutOfMemory) return e;
                continue;
            }
        }
        chain.deinit();
    }
    return error.CertChainUnverified;
}

/// The error for a gRPC status code that is not 0. The status code is null if the server did not send one.
pub fn grpcStatusToError(status: ?i32) Error {
    return if (status == null) error.ControlServiceRequestFail else error.ControlServiceError;
}

// Fetches a TRC from the control service
fn fetchTrc(topology: *const Topology, isd: u16, base: u64, serial: u64) Error!Trc {
    var request: std.ArrayList(u8) = .empty;
    defer request.deinit(gpa);
    try proto.encodeTrcRequest(&request, isd, base, serial);

    var response = try grpc.unaryCall(topology.cs_addr, proto.TRC_PATH, request.items);
    defer response.deinit();
    if (response.status != 0) return grpcStatusToError(response.status);

    // The control service answers with an empty TRC if it does not have the TRC
    const encoded = proto.trcOfResponse(response.message) catch return error.ControlServiceResponseInvalid;
    if (encoded.len == 0) return error.TrcInvalid;
    var trc = try Trc.parse(encoded);
    if (trc.isd != isd or trc.base != base or trc.serial != serial) {
        trc.deinit();
        return error.TrcInvalid;
    }
    return trc;
}

/// Updates the TRCs of an ISD up to a TRC, as far as the network does not have it: fetches the TRCs after the latest TRC
/// of the ISD from the control service, and adds each that is valid at a time and an update of the TRC before it.
/// `error.TrcInvalid` if a TRC is not such an update, also if the network has no TRC of the ISD with the same base
/// number.
pub fn updateTrcs(net: *const Network, isd: u16, base: u64, serial: u64, now: i64) Error!void {
    const store = net.trcs orelse return error.TrcInvalid;
    const latest = store.findLatest(isd) orelse return error.TrcInvalid;
    // A new base TRC resets the trust in an ISD, it is not an update of the TRCs that the network has
    if (base != latest.base) return error.TrcInvalid;

    var next_serial = latest.serial + 1;
    while (next_serial <= serial) : (next_serial += 1) {
        var trc = try fetchTrc(net.topology, isd, base, next_serial);
        // A TRC that is not valid yet cannot have signed anything
        if (now < trc.not_before) {
            trc.deinit();
            return error.TrcInvalid;
        }
        try store.addUpdate(&trc);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Tests (csnet: test_network_trcs.c). The TRCs are the ones of the test fixtures of testdata/pki, ISD 1 in PEM and
// ISD 2 in DER. The directory also has a certificate, which is not loaded as it is not a .trc file.

const testing = std.testing;
const testing_pki = @import("pki/cert_chain.zig").testing_pki;

fn testNetwork() !struct { topology: *Topology, network: Network } {
    const topo = try Topology.fromJson(
        \\{"isd_as": "1-ff00:0:111", "control_service": {"cs": {"addr": "127.0.0.1:1"}}, "border_routers": {}}
    );
    var net = Network.init(topo);
    net.trcs = try TrcStore.create();
    return .{ .topology = topo, .network = net };
}

fn loadChain() !CertChain {
    const as = testing_pki.load("ISD1-ASff00_0_133.as.crt");
    defer gpa.free(as);
    const ca = testing_pki.load("ISD1-ASff00_0_133.ca.crt");
    defer gpa.free(ca);
    return CertChain.parse(as, ca);
}

test "load_trcs" {
    var t = try testNetwork();
    defer t.topology.release();
    defer t.network.deinit();
    try loadTrcs(t.network.trcs.?, "trcs");
    const trcs = t.network.trcs.?.trcs.items;
    try testing.expectEqual(@as(usize, 2), trcs.len);
    try testing.expectEqual(@as(u32, 1 + 2), @as(u32, trcs[0].isd) + trcs[1].isd);
    try testing.expect(hasTrcs(&t.network));
}

test "load_trcs_twice" {
    var t = try testNetwork();
    defer t.topology.release();
    defer t.network.deinit();
    try loadTrcs(t.network.trcs.?, "trcs");
    try loadTrcs(t.network.trcs.?, "trcs");
    try testing.expectEqual(@as(usize, 2), t.network.trcs.?.trcs.items.len);
}

test "load_trcs_missing_dir" {
    var t = try testNetwork();
    defer t.topology.release();
    defer t.network.deinit();
    try testing.expectError(error.FileNotFound, loadTrcs(t.network.trcs.?, "missing"));
    try testing.expect(!hasTrcs(&t.network));
}

test "load_trcs_invalid" {
    var t = try testNetwork();
    defer t.topology.release();
    defer t.network.deinit();
    try testing.expectError(error.TrcInvalid, loadTrcs(t.network.trcs.?, "trcs_invalid"));
    try testing.expect(!hasTrcs(&t.network));
}

test "verify_chain" {
    var t = try testNetwork();
    defer t.topology.release();
    defer t.network.deinit();
    try loadTrcs(t.network.trcs.?, "trcs");
    var chain = try loadChain();
    defer chain.deinit();
    try verifyChain(&t.network, &chain, testing_pki.VALID_TIME);
    try testing.expectError(error.CertChainUnverified, verifyChain(&t.network, &chain, testing_pki.EXPIRED_TIME));
}

test "verify_chain_without_trcs" {
    var t = try testNetwork();
    defer t.topology.release();
    defer t.network.deinit();
    var chain = try loadChain();
    defer chain.deinit();
    try testing.expectError(error.CertChainUnverified, verifyChain(&t.network, &chain, testing_pki.VALID_TIME));
}

// A network that has the TRC that a signer refers to does not ask the control service for it
test "update_trcs_up_to_date" {
    var t = try testNetwork();
    defer t.topology.release();
    defer t.network.deinit();
    try loadTrcs(t.network.trcs.?, "trcs");
    try updateTrcs(&t.network, 1, 1, 1, testing_pki.VALID_TIME);
    try testing.expectEqual(@as(usize, 2), t.network.trcs.?.trcs.items.len);
}

test "update_trcs_trust_reset" {
    var t = try testNetwork();
    defer t.topology.release();
    defer t.network.deinit();
    try loadTrcs(t.network.trcs.?, "trcs");
    try testing.expectError(error.TrcInvalid, updateTrcs(&t.network, 1, 2, 2, testing_pki.VALID_TIME));
    try testing.expectError(error.TrcInvalid, updateTrcs(&t.network, 3, 1, 2, testing_pki.VALID_TIME));
    try testing.expectEqual(@as(usize, 2), t.network.trcs.?.trcs.items.len);
}

test "update_trcs_without_trcs" {
    var t = try testNetwork();
    defer t.topology.release();
    defer t.network.deinit();
    try testing.expectError(error.TrcInvalid, updateTrcs(&t.network, 1, 1, 2, testing_pki.VALID_TIME));
}

const NUM_THREADS = 8;
const NUM_ROUNDS = 20;

/// What each client thread of csnet's e2e test server_with_multiple_clients does: load the TRCs into its own network,
/// verify a certificate chain against them and a signature with the chain. It starts when it can read a byte from the
/// pipe `start_fd`. Returns null if all of it succeeded.
fn loadAndVerify(arg: ?*anyopaque) callconv(.c) ?*anyopaque {
    const start_fd: c_int = @intCast(@intFromPtr(arg));
    var byte: [1]u8 = undefined;
    if (sys.readFd(start_fd, &byte, 1) != 1) return @ptrFromInt(1);
    loadAndVerifyOnce() catch return @ptrFromInt(1);
    return null;
}

fn loadAndVerifyOnce() !void {
    var t = try testNetwork();
    defer t.topology.release();
    defer t.network.deinit();
    try t.network.loadTrcs("trcs");
    var chain = try loadChain();
    defer chain.deinit();
    try verifyChain(&t.network, &chain, testing_pki.VALID_TIME);
    const message = testing_pki.load("message");
    defer gpa.free(message);
    const signature = testing_pki.load("message.sig");
    defer gpa.free(signature);
    try chain.verifySignature(.ecdsa_with_sha256, &.{message}, signature);
}

// Several threads load TRCs and verify at the same time (csnet: test_load_and_verify_concurrently, for the race in the
// initialization of mbedTLS's PSA). The library has no global state of its own and std.crypto needs no initialization,
// so the threads only share the C library (malloc, files). The library is built single threaded, like the test, so
// the threads are those of the C library, as a C program that links the library would create them.
test "load_and_verify_concurrently" {
    var num_failed: usize = 0;
    for (0..NUM_ROUNDS) |_| {
        // The threads wait for a byte each, so that they start at the same time
        var start: [2]c_int = undefined;
        try testing.expectEqual(0, std.c.pipe(&start));
        defer _ = sys.closeFd(start[0]);
        defer _ = sys.closeFd(start[1]);

        var threads: [NUM_THREADS]std.c.pthread_t = undefined;
        for (&threads) |*thread| {
            const arg: ?*anyopaque = @ptrFromInt(@as(usize, @intCast(start[0])));
            try testing.expectEqual(.SUCCESS, std.c.pthread_create(thread, null, loadAndVerify, arg));
        }
        const go: [NUM_THREADS]u8 = @splat(0);
        try testing.expectEqual(NUM_THREADS, sys.writeFd(start[1], &go, go.len));
        for (threads) |thread| {
            var failed: ?*anyopaque = undefined;
            try testing.expectEqual(.SUCCESS, std.c.pthread_join(thread, &failed));
            num_failed += @intFromBool(failed != null);
        }
    }
    try testing.expectEqual(0, num_failed);
}
