//! Tests of the endhost API as the API of the control plane: the cmocka tests of csnet
//! (tests/unit/control_plane/endhost_api/test_endhost_api.c), against the mock endhost API (mock_server.zig).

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
const proto = @import("proto.zig");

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
        return createTls(replies, false);
    }

    // Over TLS with the test CA if it should
    fn createTls(replies: []const mock.Reply, tls: bool) !TestNetwork {
        const underlays = try mock.underlaysResponse(1);
        defer testing.allocator.free(underlays);
        var all: [4]mock.Reply = undefined;
        // The topology asks for the underlays of all the local ASes
        all[0] = .{ .path = LIST_UNDERLAYS_PATH, .request = "", .response = underlays };
        @memcpy(all[1..][0..replies.len], replies);
        var server = if (tls)
            try mock.MockServer.startTls(all[0 .. 1 + replies.len], "server.pem")
        else
            try mock.MockServer.start(all[0 .. 1 + replies.len]);
        errdefer server.stop() catch {};
        const topology = try Topology.fromEndhostApiWithCa(server.url(), null, mock.TLS_DIR ++ "/ca.pem");
        return .{ .mock = server, .topology = topology, .network = Network.init(topology) };
    }

    fn deinit(self: *TestNetwork) void {
        self.network.deinit();
        self.topology.release();
    }
};

fn segmentsRequest(src: Ia, dst: Ia) !Buf {
    var out: Buf = .empty;
    try proto.encodeListSegmentsRequest(&out, src.raw(), dst.raw());
    return out;
}

fn chainsRequest(isd_as: Ia, subject_key_id: []const u8) !Buf {
    var out: Buf = .empty;
    const time: u32 = @intCast(testing_pki.VALID_TIME);
    try proto.encodeListChainsRequest(&out, isd_as.raw(), subject_key_id, time, time);
    return out;
}

fn trcRequest(isd: u16, base: u64, serial: u64) !Buf {
    var out: Buf = .empty;
    try proto.encodeGetTrcRequest(&out, isd, base, serial);
    return out;
}

test "fetch_no_segments" {
    const response = try mock.okResponse("");
    defer testing.allocator.free(response);
    var request = try segmentsRequest(ia("1-ff00:0:111"), ia("2-ff00:0:211"));
    defer request.deinit(gpa);
    var t = try TestNetwork.create(&.{.{ .path = LIST_SEGMENTS_PATH, .request = request.items, .response = response }});
    defer t.deinit();

    var segments = try control_plane.fetchSegments(&t.network, t.topology.ia, ia("2-ff00:0:211"));
    defer segments.deinit();
    try t.mock.stop();
    try testing.expectEqual(@as(usize, 0), segments.ups.len);
    try testing.expectEqual(@as(usize, 0), segments.cores.len);
    try testing.expectEqual(@as(usize, 0), segments.downs.len);
}

// A path segment with one AS entry, whose segment ID tells the segments apart. `mac` and `hop_entry` change the
// hop field: its MAC, or no hop entry at all.
fn pbSegment(out: *Buf, field: u32, segment_id: u16, local: Ia, next: Ia, mac: []const u8, hop_entry: bool, info: ?[]const u8) !void {
    var hop_field: Buf = .empty;
    defer hop_field.deinit(gpa);
    try pb.putVarintField(&hop_field, 2, 1);
    try pb.putVarintField(&hop_field, 3, 63);
    try pb.putBytesField(&hop_field, 4, mac);
    var entry: Buf = .empty;
    defer entry.deinit(gpa);
    try pb.putBytesField(&entry, 1, hop_field.items);
    var body: Buf = .empty;
    defer body.deinit(gpa);
    try pb.putVarintField(&body, 1, local.raw());
    try pb.putVarintField(&body, 2, next.raw());
    if (hop_entry) try pb.putBytesField(&body, 3, entry.items);
    try pb.putVarintField(&body, 5, 1472);
    var header_and_body: Buf = .empty;
    defer header_and_body.deinit(gpa);
    try pb.putBytesField(&header_and_body, 2, body.items);
    var signed: Buf = .empty;
    defer signed.deinit(gpa);
    try pb.putBytesField(&signed, 1, header_and_body.items);
    var as_entry: Buf = .empty;
    defer as_entry.deinit(gpa);
    try pb.putBytesField(&as_entry, 1, signed.items);

    var segment_info: Buf = .empty;
    defer segment_info.deinit(gpa);
    try pb.putVarintField(&segment_info, 1, 1);
    try pb.putVarintField(&segment_info, 2, segment_id);
    var segment: Buf = .empty;
    defer segment.deinit(gpa);
    try pb.putBytesField(&segment, 1, info orelse segment_info.items);
    try pb.putBytesField(&segment, 2, as_entry.items);
    try pb.putBytesField(out, field, segment.items);
}

const MAC = [_]u8{ 1, 2, 3, 4, 5, 6 };

// Checks that a list has the one segment of an AS
fn expectSegments(segments: []const @import("../../common/path_segment.zig").PathSegment, segment_id: u16, local: Ia) !void {
    try testing.expectEqual(@as(usize, 1), segments.len);
    try testing.expectEqual(segment_id, segments[0].info.segment_id);
    try testing.expectEqual(@as(usize, 1), segments[0].as_entries.len);
    try testing.expectEqual(local, segments[0].as_entries[0].local);
}

// The up, core and down segments of a response keep their types, see the SegmentType of seg.proto
fn fetchUpCoreAndDownSegments(tls: bool) !void {
    // A path from src through the core ASes core_1 and core_2 to dst
    const src = ia("1-ff00:0:111");
    const core_1 = ia("1-ff00:0:110");
    const core_2 = ia("2-ff00:0:210");
    const dst = ia("2-ff00:0:211");

    // A segment starts at a core AS, and its ID tells it apart from the others
    var body: Buf = .empty;
    defer body.deinit(gpa);
    try pbSegment(&body, proto.UP_SEGMENTS, 0x1111, core_1, src, &MAC, true, null);
    try pbSegment(&body, proto.CORE_SEGMENTS, 0x2222, core_2, core_1, &MAC, true, null);
    try pbSegment(&body, proto.DOWN_SEGMENTS, 0x3333, core_2, dst, &MAC, true, null);
    const response = try mock.okResponse(body.items);
    defer testing.allocator.free(response);
    var request = try segmentsRequest(src, dst);
    defer request.deinit(gpa);
    var t = try TestNetwork.createTls(&.{.{ .path = LIST_SEGMENTS_PATH, .request = request.items, .response = response }}, tls);
    defer t.deinit();

    var segments = try control_plane.fetchSegments(&t.network, src, dst);
    defer segments.deinit();
    try t.mock.stop();

    // Each list has the segment of its type
    try expectSegments(segments.ups, 0x1111, core_1);
    try expectSegments(segments.cores, 0x2222, core_2);
    try expectSegments(segments.downs, 0x3333, core_2);
}

test "fetch_up_core_and_down_segments" {
    try fetchUpCoreAndDownSegments(false);
}

// The same over https, with the CA of the certificate of the endhost API
test "fetch_segments_over_https" {
    try fetchUpCoreAndDownSegments(true);
}

// A malformed segment, which a network without TRCs does not verify, is left out, and the other segments are kept
test "fetch_malformed_segments" {
    const src = ia("1-ff00:0:111");
    const core_1 = ia("1-ff00:0:110");
    const dst = ia("2-ff00:0:211");

    // The good segment is between two malformed up segments
    var body: Buf = .empty;
    defer body.deinit(gpa);
    // An up segment whose hop field has a MAC longer than the 6 bytes of a MAC
    try pbSegment(&body, proto.UP_SEGMENTS, 0x2222, core_1, src, &(@as([64]u8, @splat(0))), true, null);
    // A well-formed up segment
    try pbSegment(&body, proto.UP_SEGMENTS, 0x1111, core_1, src, &MAC, true, null);
    // An up segment whose segment information is not a protobuf message
    try pbSegment(&body, proto.UP_SEGMENTS, 0x3333, core_1, src, &MAC, true, &(@as([32]u8, @splat(0xff))));
    // A down segment whose AS entry has no hop field
    try pbSegment(&body, proto.DOWN_SEGMENTS, 0x4444, core_1, dst, &MAC, false, null);
    const response = try mock.okResponse(body.items);
    defer testing.allocator.free(response);
    var request = try segmentsRequest(src, dst);
    defer request.deinit(gpa);
    var t = try TestNetwork.create(&.{.{ .path = LIST_SEGMENTS_PATH, .request = request.items, .response = response }});
    defer t.deinit();

    var segments = try control_plane.fetchSegments(&t.network, src, dst);
    defer segments.deinit();
    try t.mock.stop();

    // Only the good segment is left
    try expectSegments(segments.ups, 0x1111, core_1);
    try testing.expectEqual(@as(usize, 0), segments.cores.len);
    try testing.expectEqual(@as(usize, 0), segments.downs.len);
}

test "fetch_segments_error" {
    const response = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
    var request = try segmentsRequest(ia("1-ff00:0:111"), ia("2-ff00:0:211"));
    defer request.deinit(gpa);
    var t = try TestNetwork.create(&.{.{ .path = LIST_SEGMENTS_PATH, .request = request.items, .response = response }});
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

    var requests = [_]Buf{ try chainsRequest(expected.ia, expected.as.subject_key_id), try chainsRequest(expected.ia, &.{ 1, 2, 3 }) };
    defer for (&requests) |*r| r.deinit(gpa);
    var t = try TestNetwork.create(&.{
        .{ .path = LIST_CHAINS_PATH, .request = requests[0].items, .response = response },
        .{ .path = LIST_CHAINS_PATH, .request = requests[1].items, .response = response },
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

    var requests = [_]Buf{ try trcRequest(1, 1, 1), try trcRequest(1, 1, 2) };
    defer for (&requests) |*r| r.deinit(gpa);
    var t = try TestNetwork.create(&.{
        .{ .path = GET_TRC_PATH, .request = requests[0].items, .response = response },
        .{ .path = GET_TRC_PATH, .request = requests[1].items, .response = empty_response },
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
