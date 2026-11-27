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

//! Segment lookup: which segments to request for a destination and the requests (csnet: lib/control_plane/segment.c).

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const Ia = @import("../ia.zig").Ia;
const SocketAddr = @import("../addr.zig").SocketAddr;
const Topology = @import("topology.zig").Topology;
const Network = @import("network.zig").Network;
const network_trcs = @import("network_trcs.zig");
const CertChain = @import("pki/cert_chain.zig").CertChain;
const errors = @import("../error.zig");
const grpc = @import("grpc.zig");
const proto = @import("proto.zig");
const pb = @import("protobuf.zig");
const as_entry = @import("../common/as_entry.zig");
const AsEntry = as_entry.AsEntry;
const path_segment = @import("../common/path_segment.zig");
const PathSegment = path_segment.PathSegment;
const hop_field = @import("../common/hop_field.zig");
const HopField = hop_field.HopField;
const path_metadata = @import("path_metadata.zig");
const GeoCoordinates = path_metadata.GeoCoordinates;
const LinkType = path_metadata.LinkType;

const gpa = sys.allocator;

/// The gRPC status code `UNKNOWN`, which the control service returns if there is no segment to a non-core AS.
const GRPC_STATUS_UNKNOWN: i32 = 2;

/// The up, core and down segments to look up, as (source, destination) pairs; null if no such segment is needed.
pub const SplitSegments = struct {
    up: ?Pair = null,
    core: ?Pair = null,
    down: ?Pair = null,

    pub const Pair = struct { src: Ia, dst: Ia };
};

/// Decides which segment types a path from `src` to `dst` needs and between which ASes (the wildcard IA is used for
/// the core of an ISD). Depending on the case, not all segments are needed:
///
/// 1. Source and destination are in the same AS: an empty path, no segments.
/// 2. Source and destination are core ASes: `[(src to dst, CORE)]`
/// 3. Same ISD, only the source is a core AS: `[(src to dst_wildcard, CORE), (dst_wildcard to dst, DOWN)]`
/// 4. Same ISD, only the destination is a core AS: `[(src to dst_wildcard, UP), (dst_wildcard to dst, CORE)]`
/// 5. Same ISD, neither is a core AS:
///    `[(src to src_wildcard, UP), (src_wildcard to dst_wildcard, CORE), (dst_wildcard to dst, DOWN)]`
/// 6. Different ISDs, only the source is a core AS: `[(src to dst_wildcard, CORE), (dst_wildcard to dst, DOWN)]`
/// 7. Different ISDs, only the destination is a core AS: `[(src to src_wildcard, UP), (src_wildcard to dst, CORE)]`
/// 8. Different ISDs, neither is a core AS:
///    `[(src to src_wildcard, UP), (src_wildcard to dst_wildcard, CORE), (dst_wildcard to dst, DOWN)]`
pub fn splitSegments(src: Ia, src_is_core: bool, dst: Ia, dst_is_core: bool) Error!SplitSegments {
    const Pair = SplitSegments.Pair;
    if (src == dst) return .{};

    if (src_is_core and dst_is_core) {
        return .{ .core = Pair{ .src = src, .dst = dst } };
    }

    if (src.isd() == dst.isd()) {
        const wildcard = src.toWildcard();
        if (src_is_core) {
            return .{ .core = Pair{ .src = src, .dst = wildcard }, .down = Pair{ .src = wildcard, .dst = dst } };
        } else if (dst_is_core) {
            return .{ .up = Pair{ .src = src, .dst = wildcard }, .core = Pair{ .src = wildcard, .dst = dst } };
        }
        return .{
            .up = Pair{ .src = src, .dst = wildcard },
            .core = Pair{ .src = wildcard, .dst = wildcard },
            .down = Pair{ .src = wildcard, .dst = dst },
        };
    }

    if (src_is_core) {
        const dst_wildcard = dst.toWildcard();
        return .{ .core = Pair{ .src = src, .dst = dst_wildcard }, .down = Pair{ .src = dst_wildcard, .dst = dst } };
    } else if (dst_is_core) {
        const src_wildcard = src.toWildcard();
        return .{ .up = Pair{ .src = src, .dst = src_wildcard }, .core = Pair{ .src = src_wildcard, .dst = dst } };
    }
    const src_wildcard = src.toWildcard();
    const dst_wildcard = dst.toWildcard();
    return .{
        .up = Pair{ .src = src, .dst = src_wildcard },
        .core = Pair{ .src = src_wildcard, .dst = dst_wildcard },
        .down = Pair{ .src = dst_wildcard, .dst = dst },
    };
}

// ---------------------------------------------------------------------------------------------------------------
// The messages of the control service as the types of the library

fn hopFieldFromProto(msg: ?proto.HopField) Error!HopField {
    const m = msg orelse return error.ControlServiceResponseInvalid;
    var mac: [hop_field.MAC_LEN]u8 = @splat(0);
    const n = @min(m.mac.len, mac.len);
    @memcpy(mac[0..n], m.mac[0..n]);
    return .{
        .egress_router_alert = false,
        .ingress_router_alert = false,
        .exp_time = @truncate(m.exp_time),
        .cons_ingress = @truncate(m.ingress),
        .cons_egress = @truncate(m.egress),
        .mac = mac,
    };
}

/// An entry of a map with uint64 keys: the key and the value (a number or the bytes of a message), with the defaults of
/// protobuf for what is missing.
const MapEntry = struct {
    key: u64 = 0,
    varint: u64 = 0,
    bytes: []const u8 = &.{},
};

fn mapEntry(bytes: []const u8, value_is_message: bool) Error!MapEntry {
    var e: MapEntry = .{};
    var r = pb.Reader.init(bytes);
    while (try r.next()) |f| switch (f.number) {
        1 => e.key = try pb.Reader.expectVarint(f),
        2 => if (value_is_message) {
            e.bytes = try pb.Reader.expectBytes(f);
        } else {
            e.varint = try pb.Reader.expectVarint(f);
        },
        else => {},
    };
    return e;
}

/// Reads the entries of the map fields `number1` and `number2` of a message with two maps of uint64 to numbers.
fn readTwoMaps(
    bytes: []const u8,
    comptime scale: u64,
    first: *as_entry.IfMap(u64),
    second: *as_entry.IfMap(u64),
) Error!void {
    var r = pb.Reader.init(bytes);
    while (try r.next()) |f| {
        const target = switch (f.number) {
            1 => first,
            2 => second,
            else => continue,
        };
        const e = try mapEntry(try pb.Reader.expectBytes(f), false);
        try target.put(gpa, e.key, e.varint * scale);
    }
}

fn geoFromProto(bytes: []const u8) Error!GeoCoordinates {
    var g: GeoCoordinates = .{ .latitude = 0, .longitude = 0 };
    errdefer g.deinit();
    var r = pb.Reader.init(bytes);
    while (try r.next()) |f| switch (f.number) {
        1 => g.latitude = try pb.Reader.expectFloat(f),
        2 => g.longitude = try pb.Reader.expectFloat(f),
        3 => {
            const s = try pb.Reader.expectBytes(f);
            if (g.address) |old| gpa.free(old);
            g.address = if (s.len == 0) null else try gpa.dupe(u8, s);
        },
        else => {},
    };
    return g;
}

fn staticInfoFromProto(bytes: []const u8) Error!as_entry.StaticInfoExtension {
    var info: as_entry.StaticInfoExtension = .{};
    errdefer info.deinit();
    var r = pb.Reader.init(bytes);
    while (try r.next()) |f| switch (f.number) {
        1 => {
            // The latency is sent in microseconds, the library uses nanoseconds
            var latency: as_entry.LatencyInfo = .{};
            errdefer latency.deinit();
            try readTwoMaps(try pb.Reader.expectBytes(f), std.time.ns_per_us, &latency.intra, &latency.inter);
            if (info.latency) |*old| old.deinit();
            info.latency = latency;
        },
        2 => {
            var bandwidth: as_entry.BandwidthInfo = .{};
            errdefer bandwidth.deinit();
            try readTwoMaps(try pb.Reader.expectBytes(f), 1, &bandwidth.intra, &bandwidth.inter);
            if (info.bandwidth) |*old| old.deinit();
            info.bandwidth = bandwidth;
        },
        3 => {
            const e = try mapEntry(try pb.Reader.expectBytes(f), true);
            var g = try geoFromProto(e.bytes);
            errdefer g.deinit();
            if (info.geo.fetchRemove(e.key)) |old| {
                var o = old.value;
                o.deinit();
            }
            try info.geo.put(gpa, e.key, g);
        },
        4 => {
            const e = try mapEntry(try pb.Reader.expectBytes(f), false);
            const t: LinkType = switch (@as(i32, @bitCast(@as(u32, @truncate(e.varint))))) {
                1 => .direct,
                2 => .multi_hop,
                3 => .open_net,
                else => .unspecified,
            };
            try info.link_type.put(gpa, e.key, t);
        },
        5 => {
            const e = try mapEntry(try pb.Reader.expectBytes(f), false);
            try info.internal_hops.put(gpa, e.key, @truncate(e.varint));
        },
        6 => {
            const s = try pb.Reader.expectBytes(f);
            if (info.note) |old| gpa.free(old);
            info.note = if (s.len == 0) null else try gpa.dupe(u8, s);
        },
        else => {},
    };
    return info;
}

fn asEntryFromProto(bytes: []const u8) Error!AsEntry {
    // The signature was verified before, see segmentsFromProto
    const body = (try proto.asEntryBody(bytes)) orelse return error.ControlServiceResponseInvalid;

    var entry: AsEntry = .{};
    errdefer entry.deinit();
    var hop_entry: ?proto.HopEntry = null;
    var peers: std.ArrayList(as_entry.PeerEntry) = .empty;
    errdefer peers.deinit(gpa);

    var r = pb.Reader.init(body);
    while (try r.next()) |f| switch (f.number) {
        1 => entry.local = Ia.fromRaw(try pb.Reader.expectVarint(f)),
        2 => entry.next = Ia.fromRaw(try pb.Reader.expectVarint(f)),
        3 => hop_entry = try proto.HopEntry.decode(try pb.Reader.expectBytes(f)),
        4 => {
            const peer = try proto.PeerEntry.decode(try pb.Reader.expectBytes(f));
            try peers.append(gpa, .{
                .hop_field = try hopFieldFromProto(peer.hop_field),
                .peer = Ia.fromRaw(peer.peer_isd_as),
                .peer_interface = @truncate(peer.peer_interface),
                .peer_mtu = @truncate(peer.peer_mtu),
            });
        },
        5 => entry.mtu = @truncate(try pb.Reader.expectVarint(f)),
        6 => {
            // PathSegmentExtensions { StaticInfoExtension static_info = 1 }, the other extensions are not used
            var er = pb.Reader.init(try pb.Reader.expectBytes(f));
            while (try er.next()) |ef| {
                if (ef.number != 1) continue;
                var info = try staticInfoFromProto(try pb.Reader.expectBytes(ef));
                if (entry.extensions.static_info) |*old| old.deinit();
                entry.extensions.static_info = info;
                _ = &info;
            }
        },
        else => {},
    };

    const he = hop_entry orelse return error.ControlServiceResponseInvalid;
    entry.hop_entry = .{
        .hop_field = try hopFieldFromProto(he.hop_field),
        .ingress_mtu = @truncate(he.ingress_mtu),
    };
    entry.peer_entries = try peers.toOwnedSlice(gpa);
    return entry;
}

fn pathSegmentFromProto(bytes: []const u8) Error!PathSegment {
    var segment: PathSegment = .{};
    errdefer segment.deinit();
    var entries: std.ArrayList(AsEntry) = .empty;
    errdefer {
        for (entries.items) |*e| e.deinit();
        entries.deinit(gpa);
    }

    var info: proto.SegmentInformation = .{};
    var r = pb.Reader.init(bytes);
    while (try r.next()) |f| switch (f.number) {
        1 => info = try proto.SegmentInformation.decode(try pb.Reader.expectBytes(f)),
        2 => try entries.append(gpa, try asEntryFromProto(try pb.Reader.expectBytes(f))),
        else => {},
    };
    segment.info = .{
        .timestamp = info.timestamp,
        // In the Go proto definition the segment ID is uint32. However, in the SCION dataplane specification the
        // segment ID is only 16-bit wide, hence it is cast down.
        .segment_id = @truncate(info.segment_id),
    };
    segment.as_entries = try entries.toOwnedSlice(gpa);
    return segment;
}

// The certificate chains that verified the AS entries of the segments of one lookup
const ChainCache = struct {
    chains: std.ArrayList(CertChain) = .empty,

    fn deinit(self: *ChainCache) void {
        for (self.chains.items) |*c| c.deinit();
        self.chains.deinit(gpa);
    }

    // Returns the verified chain of an AS with a subject key ID, from the cache or else from the control service,
    // after updating the TRCs of the network to the one that the key ID refers to
    fn get(self: *ChainCache, net: *const Network, key_id: proto.VerificationKeyId, now: i64) Error!*const CertChain {
        for (self.chains.items) |*c| {
            if (c.ia.raw() == key_id.isd_as and std.mem.eql(u8, c.as.subject_key_id, key_id.subject_key_id)) return c;
        }
        try self.chains.ensureUnusedCapacity(gpa, 1);

        // The signer refers to the latest TRC that it had, which the network may not have yet. If the network cannot
        // update its TRCs, the chain may still be verified against the TRCs that it has.
        network_trcs.updateTrcs(net, Ia.fromRaw(key_id.isd_as).isd(), key_id.trc_base, key_id.trc_serial, now) catch |e| {
            if (e == error.OutOfMemory) return e;
        };

        const chain = try network_trcs.fetchChain(net, Ia.fromRaw(key_id.isd_as), key_id.subject_key_id, now);
        self.chains.appendAssumeCapacity(chain);
        return &self.chains.items[self.chains.items.len - 1];
    }
};

// Verifies the signature of an AS entry over the parts of its signature input: its header and body, and the associated
// data in the remaining parts.
fn verifyAsEntry(net: *const Network, cache: *ChainCache, signed: proto.SignedMessage, parts: []const []const u8, now: i64) Error!void {
    var associated_data_len: usize = 0;
    for (parts[1..]) |p| associated_data_len += p.len;

    const hb = proto.HeaderAndBody.decode(signed.header_and_body) catch return error.SignatureInvalid;
    const header = proto.SignedHeader.decode(hb.header) catch return error.SignatureInvalid;
    const body_ia = proto.asEntryBodyIa(hb.body) catch return error.SignatureInvalid;
    const key_id = proto.VerificationKeyId.decode(header.verification_key_id) catch return error.SignatureInvalid;

    // The AS that created the entry signed it, with the associated data that the header announces
    if (key_id.isd_as != body_ia or header.associated_data_length < 0 or
        @as(usize, @intCast(header.associated_data_length)) != associated_data_len) return error.SignatureInvalid;

    const chain = try cache.get(net, key_id, now);
    return chain.verifySignature(@enumFromInt(header.signature_algorithm), parts, signed.signature);
}

// Verifies the signatures of the AS entries of a segment. The signature input of an AS entry is its header and body,
// followed by the segment information and the header, body and signature of each AS entry before it.
fn verifySegment(net: *const Network, cache: *ChainCache, segment_bytes: []const u8, now: i64) Error!void {
    var segment_info: []const u8 = &.{};
    var entries: std.ArrayList([]const u8) = .empty;
    defer entries.deinit(gpa);
    var r = pb.Reader.init(segment_bytes);
    while (r.next() catch return error.SignatureInvalid) |f| switch (f.number) {
        1 => segment_info = pb.Reader.expectBytes(f) catch return error.SignatureInvalid,
        2 => try entries.append(gpa, pb.Reader.expectBytes(f) catch return error.SignatureInvalid),
        else => {},
    };
    if (entries.items.len == 0) return error.SignatureInvalid;

    const parts = try gpa.alloc([]const u8, 2 + 2 * entries.items.len);
    defer gpa.free(parts);
    parts[1] = segment_info;
    for (entries.items, 0..) |entry, i| {
        const signed_bytes = (proto.asEntrySigned(entry) catch return error.SignatureInvalid) orelse return error.SignatureInvalid;
        const signed = proto.SignedMessage.decode(signed_bytes) catch return error.SignatureInvalid;
        parts[0] = signed.header_and_body;
        try verifyAsEntry(net, cache, signed, parts[0 .. 2 + 2 * i], now);
        parts[2 + 2 * i] = signed.header_and_body;
        parts[3 + 2 * i] = signed.signature;
    }
}

/// Whether the warning about the segments that are not verified was printed.
var warned_unverified = false;

/// Converts the segments of a response of the control service. Like csnet, only the first group of segments of the
/// response (all of one segment type) is converted. If a network with TRCs is given, the segments that cannot be
/// verified against them are left out; without TRCs the segments are used unverified, with a warning. The result is
/// allocated with `sys.allocator`, free it with `path_segment.freeSegments`.
fn segmentsFromProto(response: []const u8, net: ?*const Network) Error![]PathSegment {
    const group = (try proto.firstSegmentsGroup(response)) orelse return gpa.alloc(PathSegment, 0);

    // Without TRCs, the segments cannot be verified, see scion_network_load_trcs()
    const verify = if (net) |n| network_trcs.hasTrcs(n) else false;
    if (net != null and !verify and !warned_unverified) {
        warned_unverified = true;
        sys.eprint("WARNING: the path segments are not verified, as the network has no TRCs\n", .{});
    }
    const now = sys.realtime().sec;
    var cache: ChainCache = .{};
    defer cache.deinit();

    var segments: std.ArrayList(PathSegment) = .empty;
    errdefer {
        for (segments.items) |*s| s.deinit();
        segments.deinit(gpa);
    }
    var r = pb.Reader.init(group.segments);
    while (try r.next()) |f| {
        if (f.number != 1) continue;
        const bytes = try pb.Reader.expectBytes(f);
        if (verify) {
            verifySegment(net.?, &cache, bytes, now) catch |e| {
                if (e == error.OutOfMemory) return e;
                sys.eprint("Ignoring a path segment that cannot be verified ({s}, code {d})\n", .{ errors.message(e), errors.code(e) });
                continue;
            };
        }
        var segment = try pathSegmentFromProto(bytes);
        errdefer segment.deinit();
        try segments.append(gpa, segment);
    }
    return segments.toOwnedSlice(gpa);
}

const grpcStatusToError = network_trcs.grpcStatusToError;

fn request(cs_addr: SocketAddr, src: Ia, dst: Ia) Error!grpc.Response {
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(gpa);
    try (proto.SegmentsRequest{ .src_isd_as = src.raw(), .dst_isd_as = dst.raw() }).encode(&req);
    return grpc.unaryCall(cs_addr, proto.SEGMENTS_PATH, req.items);
}

fn lookupWith(cs_addr: SocketAddr, src: Ia, dst: Ia, net: ?*const Network) Error![]PathSegment {
    var response = try request(cs_addr, src, dst);
    defer response.deinit();
    if (response.status != 0) return grpcStatusToError(response.status);
    return segmentsFromProto(response.message, net);
}

/// `pathSegmentsLookup` for the control service at `cs_addr`, without verifying the segments.
pub fn lookupAt(cs_addr: SocketAddr, src: Ia, dst: Ia) Error![]PathSegment {
    return lookupWith(cs_addr, src, dst, null);
}

/// Asks the control service of the network for the segments between `src` and `dst`. If the network has TRCs, the
/// segments that cannot be verified against them are left out. The result is a slice allocated with
/// `sys.allocator`; free it with `path_segment.freeSegments`.
pub fn pathSegmentsLookup(net: *const Network, src: Ia, dst: Ia) Error![]PathSegment {
    return lookupWith(net.topology.cs_addr, src, dst, net);
}

/// `dstCoreCheck` for the control service at `cs_addr`.
pub fn dstCoreCheckAt(cs_addr: SocketAddr, src: Ia, dst: Ia) Error!bool {
    const single_isd = src.isd() == dst.isd();
    var response = try request(cs_addr, src.toWildcard(), dst);
    defer response.deinit();

    if (single_isd) {
        if (response.status != 0) return grpcStatusToError(response.status);
        const group = (try proto.firstSegmentsGroup(response.message)) orelse {
            // If it succeeds, i.e. status code 0, but has no segments, it has to be core. Non-core always needs at
            // least one segment otherwise it's disconnected, which can't be.
            return true;
        };
        return group.key == proto.SEGMENT_TYPE_CORE;
    }
    if (response.status == 0) return true;
    if (response.status == GRPC_STATUS_UNKNOWN) return false;
    return grpcStatusToError(response.status);
}

/// Determines whether the destination AS is a core AS by making a segment lookup:
///
/// 1. `src` and `dst` are in different ISDs: if a direct lookup `wildcard(src)->dst` succeeds, then `dst` is a core
///    AS, else it is not.
/// 2. `src` and `dst` are in the same ISD: a direct lookup `wildcard(src)->dst` should always succeed. If the type of
///    the segments is core, `dst` is a core AS, otherwise it is not. If there are no segments, `dst` is a core AS.
pub fn dstCoreCheck(topology: *const Topology, src: Ia, dst: Ia) Error!bool {
    return dstCoreCheckAt(topology.cs_addr, src, dst);
}

test {
    _ = @import("segment_tests.zig");
}
