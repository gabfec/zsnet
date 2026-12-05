//! Tests of the endhost API as the API of the control plane: the cmocka tests of csnet
//! (tests/unit/control_plane/endhost/test_endhost_api.c), against the mock endhost API (mock_server.zig).

const std = @import("std");
const sys = @import("../../sys.zig");
const Ia = @import("../../ia.zig").Ia;
const Network = @import("../network.zig").Network;
const Topology = @import("../topology.zig").Topology;
const control_plane = @import("../control_plane.zig");
const network_trcs = @import("../network_trcs.zig");
const CertChain = @import("../pki/cert_chain.zig").CertChain;
const testing_pki = @import("../pki/cert_chain.zig").testing_pki;
const pb = @import("../protobuf.zig");
const mock = @import("mock_server.zig");

const testing = std.testing;
const gpa = sys.allocator;
const Buf = std.ArrayList(u8);

const LIST_UNDERLAYS_PATH = "/api/scion.endhost.v1.UnderlayService/ListUnderlays";
const LIST_SEGMENTS_PATH = "/api/scion.endhost.v1.SegmentsService/ListSegments";
const LIST_CHAINS_PATH = "/api/scion.endhost.v1.TrustService/ListChains";
const GET_TRC_PATH = "/api/scion.endhost.v1.TrustService/GetTrc";

fn ia(s: []const u8) Ia {
    return Ia.parse(s) catch unreachable;
}

/// A topology and its network from a mock server that answers with the underlays and then with the other responses.
const TestNetwork = struct {
    mock: mock.MockServer,
    topology: *Topology,
    network: Network,

    fn create(replies: []const mock.Reply) !TestNetwork {
        const underlays = try mock.underlaysResponse(false);
        defer testing.allocator.free(underlays);
        var all: [4]mock.Reply = undefined;
        all[0] = .{ .path = LIST_UNDERLAYS_PATH, .response = underlays };
        @memcpy(all[1..][0..replies.len], replies);
        var server = try mock.MockServer.start(all[0 .. 1 + replies.len], false);
        errdefer server.stop() catch {};
        const topology = try Topology.fromEndhostApi(server.url(), null);
        return .{ .mock = server, .topology = topology, .network = Network.init(topology) };
    }

    fn deinit(self: *TestNetwork) void {
        self.network.deinit();
        self.topology.release();
    }
};

test "fetch_no_segments" {
    const response = try mock.okResponse("");
    defer testing.allocator.free(response);
    var t = try TestNetwork.create(&.{.{ .path = LIST_SEGMENTS_PATH, .response = response }});
    defer t.deinit();

    var segments = try control_plane.fetchSegments(&t.network, t.topology.ia, ia("2-ff00:0:211"));
    defer segments.deinit();
    try t.mock.stop();
    try testing.expectEqual(@as(usize, 0), segments.ups.len);
    try testing.expectEqual(@as(usize, 0), segments.cores.len);
    try testing.expectEqual(@as(usize, 0), segments.downs.len);
}

test "fetch_segments_error" {
    const response = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
    var t = try TestNetwork.create(&.{.{ .path = LIST_SEGMENTS_PATH, .response = response }});
    defer t.deinit();

    try testing.expectError(error.ControlServiceError, control_plane.fetchSegments(&t.network, t.topology.ia, ia("2-ff00:0:211")));
    try t.mock.stop();
}

// Answers ListChains with the chain of 1-ff00:0:133
test "fetch_chain" {
    const as_cert = testing_pki.load("ISD1-ASff00_0_133.as.crt");
    defer gpa.free(as_cert);
    const ca_cert = testing_pki.load("ISD1-ASff00_0_133.ca.crt");
    defer gpa.free(ca_cert);
    var pb_chain: Buf = .empty;
    defer pb_chain.deinit(gpa);
    try pb.putBytesField(&pb_chain, 2, as_cert);
    try pb.putBytesField(&pb_chain, 3, ca_cert);
    var body: Buf = .empty;
    defer body.deinit(gpa);
    try pb.putBytesField(&body, 1, pb_chain.items);
    const response = try mock.okResponse(body.items);
    defer testing.allocator.free(response);

    var expected = try CertChain.parse(as_cert, ca_cert);
    defer expected.deinit();

    var t = try TestNetwork.create(&.{
        .{ .path = LIST_CHAINS_PATH, .response = response },
        .{ .path = LIST_CHAINS_PATH, .response = response },
    });
    defer t.deinit();
    try t.network.loadTrcs("trcs");

    var chain = try control_plane.fetchChain(&t.network, expected.ia, expected.as.subject_key_id, testing_pki.VALID_TIME);
    try testing.expectEqual(expected.ia, chain.ia);
    chain.deinit();

    // Another subject key ID
    try testing.expectError(error.CertChainUnverified, control_plane.fetchChain(&t.network, expected.ia, &.{ 1, 2, 3 }, testing_pki.VALID_TIME));
    try t.mock.stop();
}

test "fetch_trc" {
    const trc = testing_pki.load("ISD1-B1-S1.trc");
    defer gpa.free(trc);
    var body: Buf = .empty;
    defer body.deinit(gpa);
    try pb.putBytesField(&body, 1, trc);
    const response = try mock.okResponse(body.items);
    defer testing.allocator.free(response);
    const empty_response = try mock.okResponse("");
    defer testing.allocator.free(empty_response);

    var t = try TestNetwork.create(&.{
        .{ .path = GET_TRC_PATH, .response = response },
        .{ .path = GET_TRC_PATH, .response = empty_response },
    });
    defer t.deinit();

    var fetched = try control_plane.fetchTrc(&t.network, 1, 1, 1);
    try testing.expectEqual(@as(u16, 1), fetched.isd);
    try testing.expectEqual(@as(u64, 1), fetched.base);
    try testing.expectEqual(@as(u64, 1), fetched.serial);
    fetched.deinit();

    // The endhost API does not have the TRC
    try testing.expectError(error.TrcInvalid, control_plane.fetchTrc(&t.network, 1, 1, 2));
    try t.mock.stop();
}
