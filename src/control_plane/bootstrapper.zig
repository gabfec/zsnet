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

//! The DNS bootstrapper (csnet: lib/control_plane/bootstrapper.c): finds the discovery server of the local domain
//! with DNS (NAPTR, SRV, A, AAAA) and downloads the topology from it. Not built on the ESP32.
//!
//! See https://docs.scion.org/en/latest/dev/design/endhost-bootstrap.html#dns

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const dns = @import("dns.zig");
const http1 = @import("http1.zig");
const addr_mod = @import("../addr.zig");
const SocketAddr = addr_mod.SocketAddr;
const Ip = addr_mod.Ip;

comptime {
    if (!sys.has_dns) @compileError("no bootstrapper on this platform");
}

const gpa = sys.allocator;

const DISCOVERY_SERVER_DEFAULT_PORT: u16 = 8041;
const MAX_NAPTR_RECURSION_DEPTH = 5;

/// Downloads the topology from a discovery server; replaceable in tests.
pub const Fetch = struct {
    ctx: ?*anyopaque = null,
    fetch_fn: *const fn (ctx: ?*anyopaque, addr: SocketAddr) Error![]u8,
};

fn httpFetch(_: ?*anyopaque, addr: SocketAddr) Error![]u8 {
    var host_buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&host_buf);
    addr.format(&w) catch return error.BootstrappingFail;
    return http1.get(addr, w.buffered(), "/topology");
}

/// Downloads `http://<addr>/topology`.
const http_fetch: Fetch = .{ .fetch_fn = httpFetch };

// ---------------------------------------------------------------------------------------------------------------
// Discovery

var rng_state: u64 = 0;

/// A pseudo random number (splitmix64), seeded from the clocks: it only orders the servers of equal priority.
fn random() u64 {
    if (rng_state == 0) {
        rng_state = sys.monotonicNs() ^ (@as(u64, @intCast(sys.realtime().nsec)) << 20) ^ 0x9e3779b97f4a7c15;
    }
    rng_state +%= 0x9e3779b97f4a7c15;
    var z = rng_state;
    z = (z ^ (z >> 30)) *% 0xbf58476d1ce4e5b9;
    z = (z ^ (z >> 27)) *% 0x94d049bb133111eb;
    return z ^ (z >> 31);
}

/// Sorts SRV records by priority; records of the same priority are ordered by weighted random selection (RFC 2782).
fn sortSrv(records: []dns.Srv) void {
    std.sort.insertion(dns.Srv, records, {}, struct {
        fn less(_: void, a: dns.Srv, b: dns.Srv) bool {
            return a.priority < b.priority;
        }
    }.less);

    var start: usize = 0;
    while (start < records.len) {
        var end = start;
        while (end < records.len and records[end].priority == records[start].priority) end += 1;
        // Move the next record of the group to its front, until the group is ordered
        while (start < end) : (start += 1) {
            const group = records[start..end];
            var total: u64 = 0;
            for (group) |r| total += r.weight;
            var index: usize = 0;
            if (total == 0) {
                index = @intCast(random() % group.len);
            } else {
                var pick = random() % total;
                for (group, 0..) |r, i| {
                    if (pick < r.weight) {
                        index = i;
                        break;
                    }
                    pick -= r.weight;
                }
            }
            std.mem.rotate(dns.Srv, group[0 .. index + 1], index);
        }
    }
}

const Discovery = struct {
    resolver: dns.Dns,
    fetch: Fetch,

    fn tryFetch(self: Discovery, ip: Ip, port: u16) ?[]u8 {
        return self.fetch.fetch_fn(self.fetch.ctx, .{ .ip = ip, .port = port }) catch null;
    }

    fn resolveA(self: Discovery, name: []const u8, port: u16) Error!?[]u8 {
        const ips = try dns.queryA(self.resolver, name);
        defer gpa.free(ips);
        for (ips) |ip| {
            if (self.tryFetch(.{ .v4 = ip }, port)) |topology| return topology;
        }
        return null;
    }

    fn resolveAaaa(self: Discovery, name: []const u8, port: u16) Error!?[]u8 {
        const ips = try dns.queryAaaa(self.resolver, name);
        defer gpa.free(ips);
        for (ips) |ip| {
            if (self.tryFetch(.{ .v6 = ip }, port)) |topology| return topology;
        }
        return null;
    }

    fn resolveHost(self: Discovery, name: []const u8, port: u16) Error!?[]u8 {
        if (try self.resolveAaaa(name, port)) |t| return t;
        return self.resolveA(name, port);
    }

    fn resolveSrv(self: Discovery, name: []const u8) Error!?[]u8 {
        const records = try dns.querySrv(self.resolver, name);
        defer dns.freeSrv(records);
        sortSrv(records);
        for (records) |r| {
            if (try self.resolveHost(r.target, r.port)) |t| return t;
        }
        return null;
    }

    fn resolvePtr(self: Discovery, name: []const u8) Error!?[]u8 {
        const targets = try dns.queryPtr(self.resolver, name);
        defer dns.freeNames(targets);
        for (targets) |target| {
            if (try self.resolveSrv(target)) |t| return t;
        }
        return null;
    }

    fn resolveNaptr(self: Discovery, name: []const u8, depth: usize) Error!?[]u8 {
        if (depth > MAX_NAPTR_RECURSION_DEPTH) return null;
        const records = try dns.queryNaptr(self.resolver, name);
        defer dns.freeNaptr(records);
        std.sort.insertion(dns.Naptr, records, {}, struct {
            fn less(_: void, a: dns.Naptr, b: dns.Naptr) bool {
                if (a.order != b.order) return a.order < b.order;
                return a.preference < b.preference;
            }
        }.less);
        for (records) |r| {
            const found = switch (r.flag) {
                .a => try self.resolveHost(r.target, DISCOVERY_SERVER_DEFAULT_PORT),
                .s => try self.resolveSrv(r.target),
                .none => try self.resolveNaptr(r.target, depth + 1),
            };
            if (found) |t| return t;
        }
        return null;
    }

    fn discover(self: Discovery, domain: []const u8) Error!?[]u8 {
        const name = try std.fmt.allocPrint(gpa, "_sciondiscovery._tcp.{s}", .{domain});
        defer gpa.free(name);
        if (try self.resolveSrv(name)) |t| return t;
        if (try self.resolvePtr(name)) |t| return t;
        return self.resolveNaptr(domain, 0);
    }
};

/// Locates the discovery server of the domain with DNS and downloads the topology from it (`error.BootstrappingFail`
/// if there is none). The topology text is allocated with `sys.allocator`.
pub fn discoverTopology(resolver: dns.Dns, fetch: Fetch, domain: []const u8) Error![]u8 {
    const d: Discovery = .{ .resolver = resolver, .fetch = fetch };
    return (try d.discover(domain)) orelse error.BootstrappingFail;
}

/// The domain to search for the discovery server in the content of `resolv.conf`: the first entry of the search list
/// that is not `localdomain`. Without a `search` or `domain` entry, the domain of the host name is used. The result is
/// part of one of the arguments.
pub fn searchDomain(resolv_conf: []const u8, hostname: []const u8) ?[]const u8 {
    // The words of the list: for `search` the rest of the line, for `domain` its first word
    var list: ?[]const u8 = null;
    var lines = std.mem.splitScalar(u8, resolv_conf, '\n');
    while (lines.next()) |line| {
        var words = std.mem.tokenizeAny(u8, line, " \t\r\x0b\x0c");
        const keyword = words.next() orelse continue;
        // The last one of `search` and `domain` wins.
        if (std.mem.eql(u8, keyword, "search")) {
            list = std.mem.trim(u8, words.rest(), " \t\r\x0b\x0c");
        } else if (std.mem.eql(u8, keyword, "domain")) {
            list = words.next();
        }
    }
    const words = list orelse blk: {
        if (std.mem.indexOfScalar(u8, hostname, '.')) |dot| {
            if (dot + 1 < hostname.len) break :blk hostname[dot + 1 ..];
        }
        break :blk "";
    };
    var it = std.mem.tokenizeAny(u8, words, " \t\r\x0b\x0c");
    while (it.next()) |d| {
        if (!std.mem.eql(u8, d, "localdomain")) return d;
    }
    return null;
}

/// `scion_bootstrap`: tries to automatically bootstrap the topology and store it in the file `topology_path`.
///
/// Currently, only the DNS bootstrapping method is supported.
pub fn bootstrap(topology_path: []const u8) Error!void {
    const resolv_conf = sys.readFile("/etc/resolv.conf") catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => try gpa.alloc(u8, 0),
    };
    defer gpa.free(resolv_conf);
    var hostname_buf: [256]u8 = undefined;
    const hostname = sys.dns.hostname(&hostname_buf) orelse "";

    // Search domain unknown, cannot use DNS to search discovery server
    const domain = searchDomain(resolv_conf, hostname) orelse return error.BootstrappingFail;
    const topology = try discoverTopology(dns.system, http_fetch, domain);
    defer gpa.free(topology);
    sys.writeFile(topology_path, topology) catch return error.FileNotFound;
}

// ---------------------------------------------------------------------------------------------------------------
// Tests

const testing = std.testing;
const server = @import("test_server.zig");
const ts = dns.testing_support;

const TOPOLOGY = "{\"isd_as\": \"1-ff00:0:111\"}";

fn okResponse(body: []const u8) ![]u8 {
    return std.fmt.allocPrint(testing.allocator, "HTTP/1.1 200 OK\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ body.len, body });
}

/// Fetches from the fake discovery server (the records point to unreachable addresses, the server is on `port`).
const FetchFrom = struct {
    addr: SocketAddr,

    fn fetch(ctx: ?*anyopaque, requested: SocketAddr) Error![]u8 {
        const self: *const FetchFrom = @ptrCast(@alignCast(ctx.?));
        if (requested.port == self.addr.port) return httpFetch(null, self.addr);
        return error.BootstrappingFail;
    }

    fn asFetch(self: *const FetchFrom) Fetch {
        return .{ .ctx = @constCast(self), .fetch_fn = fetch };
    }
};

fn nameRdata(name: []const u8) ![]u8 {
    var r: std.ArrayList(u8) = .empty;
    errdefer r.deinit(gpa);
    try ts.nameBytes(&r, name);
    return r.toOwnedSlice(gpa);
}

fn srvRecord(fake: *dns.FakeDns, name: []const u8, priority: u16, weight: u16, port: u16, target: []const u8) !void {
    var r: std.ArrayList(u8) = .empty;
    defer r.deinit(gpa);
    try ts.srvRdata(&r, priority, weight, port, target);
    try fake.add(name, dns.TYPE_SRV, r.items);
}

fn naptrRecord(fake: *dns.FakeDns, name: []const u8, order: u16, pref: u16, flags: []const u8, service: []const u8, regexp: []const u8, target: []const u8) !void {
    var r: std.ArrayList(u8) = .empty;
    defer r.deinit(gpa);
    try ts.naptrRdata(&r, order, pref, flags, service, regexp, target);
    try fake.add(name, dns.TYPE_NAPTR, r.items);
}

test "discovery_with_srv_record" {
    const raw = try okResponse(TOPOLOGY);
    defer testing.allocator.free(raw);
    var s = try server.Server.start(.{ .mode = .http, .raw = raw }, 1);
    var fake: dns.FakeDns = .{};
    defer fake.deinit();
    try srvRecord(&fake, "_sciondiscovery._tcp.example.com", 10, 1, 9, "dead.example.com");
    try srvRecord(&fake, "_sciondiscovery._tcp.example.com", 5, 1, s.addr.port, "ds.example.com");
    try fake.add("ds.example.com", dns.TYPE_A, &.{ 127, 0, 0, 1 });
    const from: FetchFrom = .{ .addr = s.addr };
    const topology = try discoverTopology(fake.dns(), from.asFetch(), "example.com");
    defer gpa.free(topology);
    server.freeCaptured(try s.finish());
    try testing.expectEqualStrings(TOPOLOGY, topology);
}

test "discovery_with_aaaa_record" {
    const raw = try okResponse(TOPOLOGY);
    defer testing.allocator.free(raw);
    var s = try server.Server.start(.{ .mode = .http, .raw = raw }, 1);
    var fake: dns.FakeDns = .{};
    defer fake.deinit();
    try srvRecord(&fake, "_sciondiscovery._tcp.example.com", 0, 0, s.addr.port, "ds.example.com");
    var ip: [16]u8 = @splat(0);
    ip[15] = 1;
    try fake.add("ds.example.com", dns.TYPE_AAAA, &ip);
    const from: FetchFrom = .{ .addr = s.addr };
    const topology = try discoverTopology(fake.dns(), from.asFetch(), "example.com");
    defer gpa.free(topology);
    server.freeCaptured(try s.finish());
    try testing.expectEqualStrings(TOPOLOGY, topology);
}

test "discovery_with_dns_sd" {
    const raw = try okResponse(TOPOLOGY);
    defer testing.allocator.free(raw);
    var s = try server.Server.start(.{ .mode = .http, .raw = raw }, 1);
    var fake: dns.FakeDns = .{};
    defer fake.deinit();
    const ptr = try nameRdata("instance._sciondiscovery._tcp.example.com");
    defer gpa.free(ptr);
    try fake.add("_sciondiscovery._tcp.example.com", dns.TYPE_PTR, ptr);
    try srvRecord(&fake, "instance._sciondiscovery._tcp.example.com", 0, 0, s.addr.port, "ds.example.com");
    try fake.add("ds.example.com", dns.TYPE_A, &.{ 127, 0, 0, 1 });
    const from: FetchFrom = .{ .addr = s.addr };
    const topology = try discoverTopology(fake.dns(), from.asFetch(), "example.com");
    defer gpa.free(topology);
    server.freeCaptured(try s.finish());
    try testing.expectEqualStrings(TOPOLOGY, topology);
}

test "discovery_with_naptr_record" {
    const raw = try okResponse(TOPOLOGY);
    defer testing.allocator.free(raw);
    var s = try server.Server.start(.{ .mode = .http, .raw = raw }, 1);
    var fake: dns.FakeDns = .{};
    defer fake.deinit();
    // Ignored: wrong service, non-empty regex and an unsupported flag.
    try naptrRecord(&fake, "example.com", 1, 1, "A", "other:tcp", "", "wrong.example.com");
    try naptrRecord(&fake, "example.com", 1, 2, "A", "x-sciondiscovery:tcp", "!a!b!", "wrong.example.com");
    try naptrRecord(&fake, "example.com", 1, 3, "U", "x-sciondiscovery:tcp", "", "wrong.example.com");
    // An empty flag refers to another NAPTR record, which refers to a SRV record.
    try naptrRecord(&fake, "example.com", 2, 1, "", "x-sciondiscovery:tcp", "", "next.example.com");
    try naptrRecord(&fake, "next.example.com", 1, 1, "S", "x-sciondiscovery:tcp", "", "srv.example.com");
    try srvRecord(&fake, "srv.example.com", 0, 0, s.addr.port, "ds.example.com");
    try fake.add("ds.example.com", dns.TYPE_A, &.{ 127, 0, 0, 1 });
    const from: FetchFrom = .{ .addr = s.addr };
    const topology = try discoverTopology(fake.dns(), from.asFetch(), "example.com");
    defer gpa.free(topology);
    server.freeCaptured(try s.finish());
    try testing.expectEqualStrings(TOPOLOGY, topology);
}

test "discovery_with_naptr_a_record" {
    const raw = try okResponse(TOPOLOGY);
    defer testing.allocator.free(raw);
    var s = try server.Server.start(.{ .mode = .http, .raw = raw }, 1);
    var fake: dns.FakeDns = .{};
    defer fake.deinit();
    try naptrRecord(&fake, "example.com", 1, 1, "A", "x-sciondiscovery:tcp", "", "ds.example.com");
    try fake.add("ds.example.com", dns.TYPE_A, &.{ 127, 0, 0, 1 });
    // The A record uses the default port of the discovery server: the fetch asks for it
    const Port = struct {
        var requested: u16 = 0;
        var addr: SocketAddr = undefined;
        fn fetch(_: ?*anyopaque, a: SocketAddr) Error![]u8 {
            requested = a.port;
            return httpFetch(null, addr);
        }
    };
    Port.addr = s.addr;
    const topology = try discoverTopology(fake.dns(), .{ .fetch_fn = Port.fetch }, "example.com");
    defer gpa.free(topology);
    server.freeCaptured(try s.finish());
    try testing.expectEqual(@as(u16, 8041), Port.requested);
}

test "naptr_recursion_is_limited" {
    var fake: dns.FakeDns = .{};
    defer fake.deinit();
    try naptrRecord(&fake, "example.com", 1, 1, "", "x-sciondiscovery:tcp", "", "example.com");
    const Never = struct {
        fn fetch(_: ?*anyopaque, _: SocketAddr) Error![]u8 {
            return error.BootstrappingFail;
        }
    };
    try testing.expectError(error.BootstrappingFail, discoverTopology(fake.dns(), .{ .fetch_fn = Never.fetch }, "example.com"));
}

test "discovery_without_records_fails" {
    var fake: dns.FakeDns = .{};
    defer fake.deinit();
    const Empty = struct {
        fn fetch(_: ?*anyopaque, _: SocketAddr) Error![]u8 {
            return gpa.alloc(u8, 0);
        }
    };
    try testing.expectError(error.BootstrappingFail, discoverTopology(fake.dns(), .{ .fetch_fn = Empty.fetch }, "example.com"));
}

test "srv_records_are_sorted_by_priority" {
    for (0..20) |_| {
        var records = [_]dns.Srv{
            .{ .priority = 2, .weight = 0, .port = 1, .target = @constCast("c") },
            .{ .priority = 1, .weight = 5, .port = 2, .target = @constCast("a") },
            .{ .priority = 1, .weight = 0, .port = 3, .target = @constCast("b") },
            .{ .priority = 0, .weight = 0, .port = 4, .target = @constCast("z") },
        };
        sortSrv(&records);
        try testing.expectEqualStrings("z", records[0].target);
        try testing.expectEqualStrings("c", records[3].target);
        const first = records[1].target[0];
        const second = records[2].target[0];
        try testing.expect((first == 'a' and second == 'b') or (first == 'b' and second == 'a'));
    }
}

test "srv_weights: all records come out, the heavier first more often" {
    var heavy_first: usize = 0;
    for (0..400) |_| {
        var records = [_]dns.Srv{
            .{ .priority = 1, .weight = 1, .port = 1, .target = @constCast("light") },
            .{ .priority = 1, .weight = 99, .port = 2, .target = @constCast("heavy") },
            .{ .priority = 1, .weight = 0, .port = 3, .target = @constCast("none") },
        };
        sortSrv(&records);
        var ports: u16 = 0;
        for (records) |r| ports |= @as(u16, 1) << @intCast(r.port);
        try testing.expectEqual(@as(u16, 0b1110), ports);
        if (records[0].port == 2) heavy_first += 1;
    }
    try testing.expect(heavy_first > 300);
}

test "search_domain_from_resolv_conf" {
    try testing.expectEqualStrings("example.com", searchDomain("nameserver 1.1.1.1\nsearch example.com ethz.ch\n", "h").?);
    try testing.expectEqualStrings("example.org", searchDomain("search localdomain example.org\n", "h").?);
    try testing.expectEqualStrings("b.com", searchDomain("search a.com\ndomain b.com\n", "h").?);
    try testing.expectEqual(@as(?[]const u8, null), searchDomain("search localdomain\n", "h"));
    try testing.expectEqualStrings("lan.example", searchDomain("nameserver 1.1.1.1\n", "host.lan.example").?);
    try testing.expectEqual(@as(?[]const u8, null), searchDomain("", "host"));
    try testing.expectEqual(@as(?[]const u8, null), searchDomain("", "host."));
    // CRLF line ends and tabs
    try testing.expectEqualStrings("a.com", searchDomain("search\ta.com\r\n", "h").?);
    // an empty search list does not fall back to the host name
    try testing.expectEqual(@as(?[]const u8, null), searchDomain("search\n", "host.lan.example"));
    // a domain line without a domain resets the list
    try testing.expectEqualStrings("lan.example", searchDomain("search a.com\ndomain\n", "host.lan.example").?);
}
