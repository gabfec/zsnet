//! Tests of the topology file: the cmocka tests of csnet
//! (tests/unit/control_plane/control_service/test_topology_file.c) and the ones of rsnet.
//! The topology files are the ones of tests/testdata, the working directory of the test run.

const std = @import("std");
const sys = @import("../../sys.zig");
const Error = @import("../../error.zig").Error;
const Ia = @import("../../ia.zig").Ia;
const addr_mod = @import("../../addr.zig");
const AddrFamily = addr_mod.AddrFamily;
const SocketAddr = addr_mod.SocketAddr;
const topology = @import("../topology.zig");
const topology_file = @import("topology_file.zig");
const Topology = topology.Topology;

const testing = std.testing;

fn ia(s: []const u8) Ia {
    return Ia.parse(s) catch unreachable;
}

fn loadTopology(filename: []const u8) !*Topology {
    return Topology.fromFile(filename);
}

fn expectLoadRejected(filename: []const u8) !void {
    try testing.expectError(error.TopologyInvalid, Topology.fromFile(filename));
}

fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) SocketAddr {
    return .{ .ip = .{ .v4 = .{ a, b, c, d } }, .port = port };
}

test "topology_minimal" {
    const topo = try loadTopology("minimal.json");
    defer topo.release();
    try testing.expectEqual(ia("1-ff00:0:111"), topo.localIa());
    try testing.expect(!topo.local_core);
    try testing.expectEqual(@as(usize, 1), topo.border_routers.len);
    try testing.expect(topo.cs_addr.eql(v4(127, 0, 0, 1, 31000)));

    try testing.expect((try topo.nextUnderlayHop(1)).eql(v4(127, 0, 0, 2, 31002)));
    _ = try topo.nextUnderlayHop(topology.INTERFACE_ANY);
    try testing.expectError(error.TopologyInvalid, topo.nextUnderlayHop(99));
}

test "topology_core_as" {
    const topo = try loadTopology("core_as.json");
    defer topo.release();
    try testing.expect(topo.local_core);
}

test "topology_ipv6_addresses" {
    const topo = try loadTopology("ipv6.json");
    defer topo.release();
    const underlay = try topo.nextUnderlayHop(7);
    try testing.expectEqual(AddrFamily.inet6, AddrFamily.of(underlay.ip));
    const expected: SocketAddr = .{ .ip = .{ .v6 = .{ 0xfd, 0x00, 0xf0, 0x0d, 0xca, 0xfe, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 } }, .port = 31002 };
    try testing.expect(underlay.eql(expected));
    try testing.expectEqual(AddrFamily.inet6, topo.local_addr_family);
}

// local_addr_family is derived from the control service address, not from any border router - this holds even
// when a border router has a different address family than the control service.
test "topology_address_family_comes_from_control_service" {
    const topo = try loadTopology("mixed_address_family.json");
    defer topo.release();
    try testing.expectEqual(AddrFamily.inet, topo.local_addr_family);
}

test "topology_missing_isd_as_is_rejected" {
    try expectLoadRejected("missing_isd_as.json");
}

test "topology_missing_control_service_is_rejected" {
    try expectLoadRejected("missing_control_service.json");
}

test "topology_missing_border_routers_is_rejected" {
    try expectLoadRejected("missing_border_routers.json");
}

test "topology_malformed_isd_as_is_rejected" {
    try expectLoadRejected("malformed_isd_as.json");
}

test "topology_malformed_control_service_address_is_rejected" {
    try expectLoadRejected("malformed_control_service_address.json");
}

test "topology_malformed_border_router_address_is_rejected" {
    try expectLoadRejected("malformed_border_router_address.json");
}

test "topology_top_level_non_object_is_rejected" {
    try expectLoadRejected("not_a_json_object.json");
}

test "topology_invalid_json_is_rejected" {
    try expectLoadRejected("invalid_json.json");
}

test "topology_empty_file_is_rejected" {
    try expectLoadRejected("empty.json");
}

test "topology_nonexistent_file_is_rejected" {
    try testing.expectError(error.FileNotFound, Topology.fromFile("/nonexistent/path/topology.json"));
}

// Regression test for a bug where only the first interface of each border router was kept.
// multiple_interfaces_per_border_router.json has two interfaces per border router (104+101, 105+103, 100+102);
// all six must be reachable via next_underlay_hop.
test "topology_multiple_interfaces_per_border_router" {
    const topo = try loadTopology("multiple_interfaces_per_border_router.json");
    defer topo.release();
    for ([_]u64{ 104, 101, 105, 103, 100, 102 }) |ifid| {
        _ = try topo.nextUnderlayHop(ifid);
    }
    try testing.expectEqual(@as(usize, 3), topo.border_routers.len);
}

test "topology_missing_interfaces_is_rejected" {
    try expectLoadRejected("missing_interfaces.json");
}

// ---- the tests of rsnet and of the library

test "parse_address_variants" {
    try testing.expect((try topology_file.parseAddress("10.0.0.1:80")).eql(v4(10, 0, 0, 1, 80)));
    const v6 = try topology_file.parseAddress("[::1]:80");
    try testing.expect(v6.ip == .v6);
    try testing.expectEqual(@as(u16, 80), v6.port);
    for ([_][]const u8{ "", "10.0.0.1", "10.0.0.1:", "10.0.0.1:99999", "[::1:80", "::1:80", "a.b.c.d:80", "[10.0.0.1]:80", "[::1]x:80" }) |invalid| {
        testing.expectError(error.TopologyInvalid, topology_file.parseAddress(invalid)) catch |e| {
            std.debug.print("accepted: {s}\n", .{invalid});
            return e;
        };
    }
}

test "topology: from json" {
    const text =
        \\{"isd_as": "2-ff00:0:222", "attributes": ["issuing", "core"],
        \\ "control_service": {"cs1": {"addr": "192.168.0.1:30252"}, "cs2": {"addr": "192.168.0.2:1"}},
        \\ "border_routers": {"br1": {"internal_addr": "192.168.0.3:30001", "interfaces": {"1": {}, "17": {}}},
        \\                    "br2": {"internal_addr": "192.168.0.4:30002", "interfaces": {}}},
        \\ "extra": [1, 2, {"x": null}]}
    ;
    const topo = try Topology.fromJson(text);
    defer topo.release();
    try testing.expectEqual(ia("2-ff00:0:222"), topo.ia);
    try testing.expect(topo.local_core);
    // the first control service of the file
    try testing.expect(topo.cs_addr.eql(v4(192, 168, 0, 1, 30252)));
    try testing.expectEqual(@as(usize, 2), topo.border_routers.len);
    try testing.expectEqualSlices(u64, &.{ 1, 17 }, topo.border_routers[0].ifids);
    try testing.expectEqual(@as(usize, 0), topo.border_routers[1].ifids.len);
    // the interface ANY gives the first border router
    try testing.expect((try topo.nextUnderlayHop(topology.INTERFACE_ANY)).eql(v4(192, 168, 0, 3, 30001)));
    try testing.expect((try topo.nextUnderlayHop(17)).eql(v4(192, 168, 0, 3, 30001)));
}

test "topology: no border routers is fine, malformed members are not" {
    const base =
        \\{"isd_as": "1-ff00:0:1", "control_service": {"cs": {"addr": "10.0.0.1:1"}}, "border_routers": %s}
    ;
    var buf: [256]u8 = undefined;
    const cases = [_]struct { routers: []const u8, ok: bool }{
        .{ .routers = "{}", .ok = true },
        .{ .routers = "[]", .ok = false },
        .{ .routers = "{\"br\": 5}", .ok = false },
        .{ .routers = "{\"br\": {\"internal_addr\": 5, \"interfaces\": {}}}", .ok = false },
        .{ .routers = "{\"br\": {\"internal_addr\": \"10.0.0.2:2\", \"interfaces\": []}}", .ok = false },
        .{ .routers = "{\"br\": {\"internal_addr\": \"10.0.0.2:2\", \"interfaces\": {\"x\": {}}}}", .ok = false },
        .{ .routers = "{\"br\": {\"internal_addr\": \"10.0.0.2:2\", \"interfaces\": {\"-1\": {}}}}", .ok = false },
        .{ .routers = "{\"br\": {\"interfaces\": {}}}", .ok = false },
    };
    for (cases) |c| {
        const text = std.mem.replaceOwned(u8, testing.allocator, base, "%s", c.routers) catch unreachable;
        defer testing.allocator.free(text);
        _ = &buf;
        if (c.ok) {
            const topo = try Topology.fromJson(text);
            topo.release();
        } else {
            testing.expectError(error.TopologyInvalid, Topology.fromJson(text)) catch |e| {
                std.debug.print("accepted: {s}\n", .{c.routers});
                return e;
            };
        }
    }
}

test "topology: wrong types of the top level members" {
    const cases = [_][]const u8{
        "{}",
        "{\"isd_as\": 5}",
        "{\"isd_as\": \"1-ff00:0:1\", \"control_service\": []}",
        "{\"isd_as\": \"1-ff00:0:1\", \"control_service\": {}, \"border_routers\": {}}",
        "{\"isd_as\": \"1-ff00:0:1\", \"control_service\": {\"cs\": {}}, \"border_routers\": {}}",
        "{\"isd_as\": \"1-ff00:0:1\", \"control_service\": {\"cs\": {\"addr\": 1}}, \"border_routers\": {}}",
        "[1, 2]",
        "\"text\"",
        "null",
        "{\"isd_as\": \"1-ff00:0:1\"} trailing",
    };
    for (cases) |text| {
        testing.expectError(error.TopologyInvalid, Topology.fromJson(text)) catch |e| {
            std.debug.print("accepted: {s}\n", .{text});
            return e;
        };
    }
}

test "topology: the attributes may be missing or malformed" {
    const text =
        \\{"isd_as": "1-ff00:0:1", "attributes": %s, "control_service": {"cs": {"addr": "10.0.0.1:1"}}, "border_routers": {}}
    ;
    const cases = [_]struct { attrs: []const u8, core: bool }{
        .{ .attrs = "[\"core\"]", .core = true },
        .{ .attrs = "[]", .core = false },
        .{ .attrs = "[\"issuing\", 5, null, \"core\"]", .core = true },
        .{ .attrs = "\"core\"", .core = false },
        .{ .attrs = "{\"core\": true}", .core = false },
        .{ .attrs = "[\"Core\"]", .core = false },
    };
    for (cases) |c| {
        const doc = try std.mem.replaceOwned(u8, testing.allocator, text, "%s", c.attrs);
        defer testing.allocator.free(doc);
        const topo = try Topology.fromJson(doc);
        defer topo.release();
        try testing.expectEqual(c.core, topo.local_core);
    }
}

test "topology: reference counting" {
    const topo = try Topology.fromJson(
        \\{"isd_as": "1-ff00:0:1", "control_service": {"cs": {"addr": "10.0.0.1:1"}}, "border_routers": {}}
    );
    const Network = @import("../network.zig").Network;
    var net = Network.init(topo);
    try testing.expectEqual(@as(usize, 2), topo.refs);
    // the topology may be released before the network
    topo.release();
    try testing.expectEqual(AddrFamily.inet, net.localAddrFamily());
    net.deinit();
}
