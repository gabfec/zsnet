//! Tests of the topology of the endhost API: the cmocka tests of csnet
//! (tests/unit/control_plane/endhost_api/test_topology_api.c), against the mock endhost API (mock_server.zig).

const std = @import("std");
const Error = @import("../../error.zig").Error;
const Ia = @import("../../ia.zig").Ia;
const AddrFamily = @import("../../addr.zig").AddrFamily;
const SocketAddr = @import("../../addr.zig").SocketAddr;
const Topology = @import("../topology.zig").Topology;
const mock = @import("mock_server.zig");

const testing = std.testing;

const LIST_UNDERLAYS_PATH = "/api/scion.endhost.v1.UnderlayService/ListUnderlays";

fn ia(s: []const u8) Ia {
    return Ia.parse(s) catch unreachable;
}

// Creates a topology from a mock server that answers with the underlays
fn createTopology(local_ia: ?Ia, n_local_ases: usize) !Error!*Topology {
    return createTopologyTls(local_ia, n_local_ases, false);
}

// Creates a topology from a mock server that answers with the underlays, over TLS with the test CA if it should
fn createTopologyTls(local_ia: ?Ia, n_local_ases: usize, tls: bool) !Error!*Topology {
    const response = try mock.underlaysResponse(n_local_ases);
    defer testing.allocator.free(response);
    var request: std.ArrayList(u8) = .empty;
    defer request.deinit(@import("../../sys.zig").allocator);
    if (local_ia) |i| try @import("../protobuf.zig").putVarintField(&request, 1, i.raw());
    const replies = [_]mock.Reply{.{ .path = LIST_UNDERLAYS_PATH, .request = request.items, .response = response }};
    var server = if (tls) try mock.MockServer.startTls(&replies, "server.pem") else try mock.MockServer.start(&replies);
    const result = if (tls)
        Topology.fromEndhostApiWithCa(server.url(), local_ia, mock.TLS_DIR ++ "/ca.pem")
    else
        Topology.fromEndhostApi(server.url(), local_ia);
    try server.stop();
    return result;
}

test "topology_of_the_only_local_as" {
    const topology = try (try createTopology(null, 1));
    defer topology.release();

    try testing.expectEqual(ia("1-ff00:0:111"), topology.localIa());
    try testing.expectEqual(AddrFamily.inet, topology.local_addr_family);
    const expected: SocketAddr = .{ .ip = .{ .v4 = .{ 192, 0, 2, 1 } }, .port = 30042 };
    try testing.expect((try topology.nextUnderlayHop(2)).eql(expected));
    // The router of the other AS is not a next hop
    try testing.expectError(error.TopologyInvalid, topology.nextUnderlayHop(3));
}

test "topology_of_one_of_several_local_ases" {
    const topology = try (try createTopology(ia("1-ff00:0:112"), 2));
    defer topology.release();
    try testing.expectEqual(ia("1-ff00:0:112"), topology.localIa());
    try testing.expectEqual(AddrFamily.inet6, topology.local_addr_family);
}

test "topology_needs_a_local_as" {
    try testing.expectError(error.TopologyInvalid, try createTopology(null, 2));
    try testing.expectError(error.TopologyInvalid, try createTopology(ia("1-ff00:0:113"), 1));
}

// Older endhost API servers send no local ASes: the AS of the routers is the local AS
test "topology_without_local_ases" {
    const topology = try (try createTopology(ia("1-ff00:0:111"), 0));
    try testing.expectEqual(ia("1-ff00:0:111"), topology.localIa());
    _ = try topology.nextUnderlayHop(2);
    topology.release();

    // The routers are of two ASes, so no AS is the only one
    try testing.expectError(error.TopologyInvalid, try createTopology(null, 0));
    try testing.expectError(error.TopologyInvalid, try createTopology(ia("1-ff00:0:113"), 0));
}

// The endhost API over https, with the CA of its certificate
test "topology_over_https" {
    const topology = try (try createTopologyTls(null, 1, true));
    defer topology.release();
    try testing.expectEqual(ia("1-ff00:0:111"), topology.localIa());
    try testing.expectEqual(@as(u16, 30042), (try topology.nextUnderlayHop(2)).port);
}
