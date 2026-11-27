//! Tests of the segment lookup: the cmocka tests of csnet (tests/unit/control_plane/test_segment.c) and the ones of
//! rsnet, against a fake control service (test_server.zig).

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const Ia = @import("../ia.zig").Ia;
const segment = @import("segment.zig");
const path_segment = @import("../common/path_segment.zig");
const as_entry = @import("../common/as_entry.zig");
const path_metadata = @import("path_metadata.zig");
const pb = @import("protobuf.zig");
const proto = @import("proto.zig");
const server = @import("test_server.zig");

const testing = std.testing;
const gpa = sys.allocator;

fn ia(s: []const u8) Ia {
    return Ia.parse(s) catch unreachable;
}

const Pair = segment.SplitSegments.Pair;

fn expectSplit(src: Ia, src_core: bool, dst: Ia, dst_core: bool, expected: segment.SplitSegments) !void {
    const got = try segment.splitSegments(src, src_core, dst, dst_core);
    try testing.expectEqual(expected, got);
}

test "split_segments_same_as" {
    const a = ia("1-ff00:0:110");
    try expectSplit(a, false, a, false, .{});
}

// Case (2): both ASes are core, regardless of ISD - a single CORE segment.
test "split_segments_both_core" {
    const src = ia("1-ff00:0:110");
    const dst = ia("1-ff00:0:120");
    try expectSplit(src, true, dst, true, .{ .core = Pair{ .src = src, .dst = dst } });
    const far = ia("2-ff00:0:210");
    try expectSplit(src, true, far, true, .{ .core = Pair{ .src = src, .dst = far } });
}

test "split_segments_same_isd_src_core" {
    const src = ia("1-ff00:0:110");
    const dst = ia("1-ff00:0:111");
    const w = src.toWildcard();
    try expectSplit(src, true, dst, false, .{ .core = Pair{ .src = src, .dst = w }, .down = Pair{ .src = w, .dst = dst } });
}

test "split_segments_same_isd_dst_core" {
    const src = ia("1-ff00:0:111");
    const dst = ia("1-ff00:0:110");
    const w = src.toWildcard();
    try expectSplit(src, false, dst, true, .{ .up = Pair{ .src = src, .dst = w }, .core = Pair{ .src = w, .dst = dst } });
}

test "split_segments_same_isd_neither_core" {
    const src = ia("1-ff00:0:111");
    const dst = ia("1-ff00:0:112");
    const w = src.toWildcard();
    try expectSplit(src, false, dst, false, .{
        .up = Pair{ .src = src, .dst = w },
        .core = Pair{ .src = w, .dst = w },
        .down = Pair{ .src = w, .dst = dst },
    });
}

test "split_segments_diff_isd_src_core" {
    const src = ia("1-ff00:0:110");
    const dst = ia("2-ff00:0:211");
    const w = dst.toWildcard();
    try expectSplit(src, true, dst, false, .{ .core = Pair{ .src = src, .dst = w }, .down = Pair{ .src = w, .dst = dst } });
}

test "split_segments_diff_isd_dst_core" {
    const src = ia("1-ff00:0:111");
    const dst = ia("2-ff00:0:210");
    const w = src.toWildcard();
    try expectSplit(src, false, dst, true, .{ .up = Pair{ .src = src, .dst = w }, .core = Pair{ .src = w, .dst = dst } });
}

test "split_segments_diff_isd_neither_core" {
    const src = ia("1-ff00:0:111");
    const dst = ia("2-ff00:0:211");
    const sw = src.toWildcard();
    const dw = dst.toWildcard();
    try expectSplit(src, false, dst, false, .{
        .up = Pair{ .src = src, .dst = sw },
        .core = Pair{ .src = sw, .dst = dw },
        .down = Pair{ .src = dw, .dst = dst },
    });
}

test "free_pathseglist_internal" {
    const list = try gpa.alloc(path_segment.PathSegment, 2);
    list[0] = .{};
    list[1] = .{};
    // the entries of the segments are freed as well
    list[1].as_entries = try gpa.alloc(as_entry.AsEntry, 1);
    list[1].as_entries[0] = .{};
    list[1].as_entries[0].peer_entries = try gpa.alloc(as_entry.PeerEntry, 2);
    path_segment.freeSegments(list);
}

// ---- requests to servers that do not speak gRPC

fn expectRequestsFail(addr: @import("../addr.zig").SocketAddr, expected: Error) !void {
    const src = ia("1-ff00:0:111");
    const dst = ia("1-ff00:0:112");
    try testing.expectError(expected, segment.lookupAt(addr, src, dst));
    try testing.expectError(expected, segment.dstCoreCheckAt(addr, src, dst));
}

test "requests_control_service_not_reachable" {
    // Nothing listens on the port after the listening socket is closed.
    try expectRequestsFail(try server.closedPort(), error.ControlServiceConnectFail);
}

test "requests_control_service_closes_connection" {
    var s = try server.Server.start(.{ .mode = .close_at_once }, 2);
    try expectRequestsFail(s.addr, error.ControlServiceRequestFail);
    server.freeCaptured(try s.finish());
}

test "requests_control_service_sends_garbage" {
    var s = try server.Server.start(.{ .mode = .garbage }, 2);
    try expectRequestsFail(s.addr, error.ControlServiceRequestFail);
    server.freeCaptured(try s.finish());
}

// ---- a control service that speaks gRPC

const Buf = std.ArrayList(u8);

fn pbHopField(out: *Buf, ingress: u64, egress: u64) !void {
    try pb.putVarintField(out, 1, ingress);
    try pb.putVarintField(out, 2, egress);
    try pb.putVarintField(out, 3, 63);
    try pb.putBytesField(out, 4, &.{ 1, 2, 3, 4, 5, 6 });
}

fn pbMapEntry(out: *Buf, number: u32, key: u64, value: u64) !void {
    var e: Buf = .empty;
    defer e.deinit(gpa);
    try pb.putVarintField(&e, 1, key);
    try pb.putVarintField(&e, 2, value);
    try pb.putBytesField(out, number, e.items);
}

fn pbStaticInfo(out: *Buf) !void {
    var latency: Buf = .empty;
    defer latency.deinit(gpa);
    try pbMapEntry(&latency, 1, 1, 1_500_000);
    try pbMapEntry(&latency, 2, 2, 250);
    try pb.putBytesField(out, 1, latency.items);

    var bandwidth: Buf = .empty;
    defer bandwidth.deinit(gpa);
    try pbMapEntry(&bandwidth, 1, 1, 1000);
    try pb.putBytesField(out, 2, bandwidth.items);

    var geo: Buf = .empty;
    defer geo.deinit(gpa);
    var coordinates: Buf = .empty;
    defer coordinates.deinit(gpa);
    try pb.putFloatField(&coordinates, 1, 47.5);
    try pb.putFloatField(&coordinates, 2, 8.25);
    try pb.putBytesField(&coordinates, 3, "Zurich");
    try pb.putVarintField(&geo, 1, 1);
    try pb.putBytesField(&geo, 2, coordinates.items);
    try pb.putBytesField(out, 3, geo.items);

    try pbMapEntry(out, 4, 2, 3);
    try pbMapEntry(out, 5, 1, 4);
    try pb.putBytesField(out, 6, "a note");
}

fn pbAsEntry(out: *Buf, local: Ia, next: Ia, ingress: u64, egress: u64) !void {
    var body: Buf = .empty;
    defer body.deinit(gpa);
    try pb.putVarintField(&body, 1, local.raw());
    try pb.putVarintField(&body, 2, next.raw());

    var hf: Buf = .empty;
    defer hf.deinit(gpa);
    try pbHopField(&hf, ingress, egress);
    var hop_entry: Buf = .empty;
    defer hop_entry.deinit(gpa);
    try pb.putBytesField(&hop_entry, 1, hf.items);
    try pb.putVarintField(&hop_entry, 2, 1472);
    try pb.putBytesField(&body, 3, hop_entry.items);

    var peer_hf: Buf = .empty;
    defer peer_hf.deinit(gpa);
    try pbHopField(&peer_hf, 7, egress);
    var peer: Buf = .empty;
    defer peer.deinit(gpa);
    try pb.putVarintField(&peer, 1, ia("1-ff00:0:130").raw());
    try pb.putVarintField(&peer, 2, 7);
    try pb.putVarintField(&peer, 3, 1400);
    try pb.putBytesField(&peer, 4, peer_hf.items);
    try pb.putBytesField(&body, 4, peer.items);

    try pb.putVarintField(&body, 5, 1500);

    var info: Buf = .empty;
    defer info.deinit(gpa);
    try pbStaticInfo(&info);
    var extensions: Buf = .empty;
    defer extensions.deinit(gpa);
    try pb.putBytesField(&extensions, 1, info.items);
    try pb.putBytesField(&body, 6, extensions.items);

    var hb: Buf = .empty;
    defer hb.deinit(gpa);
    try pb.putBytesField(&hb, 2, body.items);
    var signed: Buf = .empty;
    defer signed.deinit(gpa);
    try pb.putBytesField(&signed, 1, hb.items);
    var entry: Buf = .empty;
    defer entry.deinit(gpa);
    try pb.putBytesField(&entry, 1, signed.items);
    try pb.putBytesField(out, 2, entry.items);
}

/// A response with `segments` segments of the type `key`, as the control service sends it.
fn pbResponse(key: u64, segments: usize) !Buf {
    var info: Buf = .empty;
    defer info.deinit(gpa);
    try pb.putVarintField(&info, 1, 1_700_000_000);
    try pb.putVarintField(&info, 2, 0x1234);

    var seg: Buf = .empty;
    defer seg.deinit(gpa);
    try pb.putBytesField(&seg, 1, info.items);
    try pbAsEntry(&seg, ia("1-ff00:0:110"), ia("1-ff00:0:111"), 0, 5);
    try pbAsEntry(&seg, ia("1-ff00:0:111"), Ia.fromRaw(0), 2, 0);

    var group: Buf = .empty;
    defer group.deinit(gpa);
    for (0..segments) |_| try pb.putBytesField(&group, 1, seg.items);

    var entry: Buf = .empty;
    defer entry.deinit(gpa);
    try pb.putVarintField(&entry, 1, key);
    try pb.putBytesField(&entry, 2, group.items);

    var response: Buf = .empty;
    errdefer response.deinit(gpa);
    try pb.putBytesField(&response, 1, entry.items);
    return response;
}

const Lookup = struct { result: Error![]path_segment.PathSegment, captured: []server.Captured };

fn lookup(reply: server.Reply, src: Ia, dst: Ia) !Lookup {
    var s = try server.Server.start(reply, 1);
    const result = segment.lookupAt(s.addr, src, dst);
    return .{ .result = result, .captured = try s.finish() };
}

fn expectRequest(captured: []server.Captured, src: u64, dst: u64) !void {
    try testing.expectEqual(@as(usize, 1), captured.len);
    try testing.expectEqualStrings(proto.SEGMENTS_PATH, captured[0].path);
    const req = try proto.SegmentsRequest.decode(captured[0].message);
    try testing.expectEqual(src, req.src_isd_as);
    try testing.expectEqual(dst, req.dst_isd_as);
}

test "lookup_decodes_segments" {
    var response = try pbResponse(1, 2);
    defer response.deinit(gpa);
    const src = ia("1-ff00:0:111");
    const dst = ia("1-ff00:0:110");
    const r = try lookup(.{ .status = 0, .message = response.items }, src, dst);
    defer server.freeCaptured(r.captured);
    const segments = try r.result;
    defer path_segment.freeSegments(segments);
    try expectRequest(r.captured, src.raw(), dst.raw());

    try testing.expectEqual(@as(usize, 2), segments.len);
    const seg = segments[0];
    try testing.expectEqual(@as(i64, 1_700_000_000), seg.info.timestamp);
    try testing.expectEqual(@as(u16, 0x1234), seg.info.segment_id);
    try testing.expectEqual(@as(usize, 2), seg.as_entries.len);
    const entry = seg.as_entries[0];
    try testing.expectEqual(ia("1-ff00:0:110"), entry.local);
    try testing.expectEqual(ia("1-ff00:0:111"), entry.next);
    try testing.expectEqual(@as(u16, 1500), entry.mtu);
    try testing.expectEqual(@as(u16, 1472), entry.hop_entry.ingress_mtu);
    try testing.expectEqual(@as(u16, 5), entry.hop_entry.hop_field.cons_egress);
    try testing.expectEqual(@as(u8, 63), entry.hop_entry.hop_field.exp_time);
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4, 5, 6 }, &entry.hop_entry.hop_field.mac);
    try testing.expectEqual(@as(usize, 1), entry.peer_entries.len);
    try testing.expectEqual(ia("1-ff00:0:130"), entry.peer_entries[0].peer);
    try testing.expectEqual(@as(u16, 7), entry.peer_entries[0].peer_interface);
    try testing.expectEqual(@as(u16, 1400), entry.peer_entries[0].peer_mtu);

    const info = entry.extensions.static_info.?;
    const latency = info.latency.?;
    try testing.expectEqual(@as(u64, 1_500_000_000), latency.intra.get(1).?);
    try testing.expectEqual(@as(u64, 250_000), latency.inter.get(2).?);
    try testing.expectEqual(@as(u64, 1000), info.bandwidth.?.intra.get(1).?);
    try testing.expectEqual(@as(u32, 0), info.bandwidth.?.inter.count());
    const geo = info.geo.get(1).?;
    try testing.expectEqualStrings("Zurich", geo.address.?);
    try testing.expectEqual(@as(f32, 47.5), geo.latitude);
    try testing.expectEqual(@as(f32, 8.25), geo.longitude);
    try testing.expectEqual(path_metadata.LinkType.open_net, info.link_type.get(2).?);
    try testing.expectEqual(@as(u32, 4), info.internal_hops.get(1).?);
    try testing.expectEqualStrings("a note", info.note.?);

    // the last AS entry of the segment has no next AS and no extension of its own beyond the same test data
    try testing.expectEqual(Ia.fromRaw(0), seg.as_entries[1].next);
}

test "lookup_without_segments_is_empty" {
    const r = try lookup(.{ .status = 0, .message = "" }, ia("1-ff00:0:111"), ia("1-ff00:0:110"));
    defer server.freeCaptured(r.captured);
    const segments = try r.result;
    defer path_segment.freeSegments(segments);
    try testing.expectEqual(@as(usize, 0), segments.len);
}

test "lookup_grpc_error_status" {
    const r = try lookup(.{ .status = 2 }, ia("1-ff00:0:111"), ia("1-ff00:0:110"));
    defer server.freeCaptured(r.captured);
    try testing.expectError(error.ControlServiceError, r.result);
}

test "lookup_without_grpc_status" {
    const r = try lookup(.{ .status = null }, ia("1-ff00:0:111"), ia("1-ff00:0:110"));
    defer server.freeCaptured(r.captured);
    try testing.expectError(error.ControlServiceRequestFail, r.result);
}

test "lookup_invalid_response" {
    const r = try lookup(.{ .status = 0, .message = &.{ 0xff, 0xff, 0xff } }, ia("1-ff00:0:111"), ia("1-ff00:0:110"));
    defer server.freeCaptured(r.captured);
    try testing.expectError(error.ControlServiceResponseInvalid, r.result);
}

test "lookup_incomplete_segments_are_invalid" {
    // a segment whose AS entry has no signed message
    var seg: Buf = .empty;
    defer seg.deinit(gpa);
    try pb.putBytesField(&seg, 2, "");
    var group: Buf = .empty;
    defer group.deinit(gpa);
    try pb.putBytesField(&group, 1, seg.items);
    var entry: Buf = .empty;
    defer entry.deinit(gpa);
    try pb.putVarintField(&entry, 1, 1);
    try pb.putBytesField(&entry, 2, group.items);
    var response: Buf = .empty;
    defer response.deinit(gpa);
    try pb.putBytesField(&response, 1, entry.items);

    const r = try lookup(.{ .status = 0, .message = response.items }, ia("1-ff00:0:111"), ia("1-ff00:0:110"));
    defer server.freeCaptured(r.captured);
    try testing.expectError(error.ControlServiceResponseInvalid, r.result);
}

test "lookup_gzip_messages_are_decompressed" {
    var response = try pbResponse(1, 1);
    defer response.deinit(gpa);
    // stored DEFLATE block in a gzip file: header, block, the checksum and the size (not verified)
    var gz: Buf = .empty;
    defer gz.deinit(gpa);
    try gz.appendSlice(gpa, &.{ 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3 });
    try gz.appendSlice(gpa, &.{ 1, @intCast(response.items.len & 0xff), @intCast(response.items.len >> 8), @intCast(~response.items.len & 0xff), @intCast((~response.items.len >> 8) & 0xff) });
    try gz.appendSlice(gpa, response.items);
    try gz.appendSlice(gpa, &.{ 0, 0, 0, 0, 0, 0, 0, 0 });
    const r = try lookup(.{ .status = 0, .message = gz.items, .compressed = true }, ia("1-ff00:0:111"), ia("1-ff00:0:110"));
    defer server.freeCaptured(r.captured);
    const segments = try r.result;
    defer path_segment.freeSegments(segments);
    try testing.expectEqual(@as(usize, 1), segments.len);
}

fn coreCheck(reply: server.Reply, src: Ia, dst: Ia) !struct { result: Error!bool, captured: []server.Captured } {
    var s = try server.Server.start(reply, 1);
    const result = segment.dstCoreCheckAt(s.addr, src, dst);
    return .{ .result = result, .captured = try s.finish() };
}

test "dst_core_check_same_isd" {
    const Case = struct { key: u64, expected: bool };
    for ([_]Case{ .{ .key = 3, .expected = true }, .{ .key = 1, .expected = false }, .{ .key = 2, .expected = false } }) |c| {
        var response = try pbResponse(c.key, 1);
        defer response.deinit(gpa);
        const r = try coreCheck(.{ .status = 0, .message = response.items }, ia("1-ff00:0:111"), ia("1-ff00:0:110"));
        defer server.freeCaptured(r.captured);
        try testing.expectEqual(c.expected, try r.result);
        // The lookup is done from the wildcard of the source.
        try expectRequest(r.captured, ia("1-ff00:0:111").toWildcard().raw(), ia("1-ff00:0:110").raw());
    }
}

test "dst_core_check_same_isd_no_segments_is_core" {
    const r = try coreCheck(.{ .status = 0, .message = "" }, ia("1-ff00:0:111"), ia("1-ff00:0:110"));
    defer server.freeCaptured(r.captured);
    try testing.expect(try r.result);
}

test "dst_core_check_same_isd_errors" {
    const r = try coreCheck(.{ .status = 2 }, ia("1-ff00:0:111"), ia("1-ff00:0:110"));
    defer server.freeCaptured(r.captured);
    try testing.expectError(error.ControlServiceError, r.result);
    const r2 = try coreCheck(.{ .status = null }, ia("1-ff00:0:111"), ia("1-ff00:0:110"));
    defer server.freeCaptured(r2.captured);
    try testing.expectError(error.ControlServiceRequestFail, r2.result);
}

test "dst_core_check_different_isd" {
    const Case = struct { status: i32, expected: Error!bool };
    for ([_]Case{ .{ .status = 0, .expected = true }, .{ .status = 2, .expected = false }, .{ .status = 5, .expected = error.ControlServiceError } }) |c| {
        const r = try coreCheck(.{ .status = c.status }, ia("1-ff00:0:111"), ia("2-ff00:0:210"));
        defer server.freeCaptured(r.captured);
        try testing.expectEqual(c.expected, r.result);
    }
}

test "path_segments_lookup and dst_core_check of a topology" {
    const Topology = @import("topology.zig").Topology;
    var response = try pbResponse(3, 1);
    defer response.deinit(gpa);
    var s = try server.Server.start(.{ .status = 0, .message = response.items }, 2);

    const topo = try Topology.fromJson(
        \\{"isd_as": "1-ff00:0:111", "control_service": {"cs": {"addr": "127.0.0.1:1"}}, "border_routers": {}}
    );
    defer topo.release();
    topo.cs_addr = s.addr;
    var net = @import("network.zig").Network.init(topo);
    defer net.deinit();
    const segments = try segment.pathSegmentsLookup(&net, ia("1-ff00:0:111"), ia("1-ff00:0:110"));
    path_segment.freeSegments(segments);
    try testing.expect(try segment.dstCoreCheck(topo, ia("1-ff00:0:111"), ia("1-ff00:0:110")));
    server.freeCaptured(try s.finish());
}

// A network with TRCs leaves out the segments that cannot be verified: the segments of the fake control service are
// not signed.
test "path_segments_lookup verifies the segments with the TRCs of the network" {
    const Topology = @import("topology.zig").Topology;
    const network_trcs = @import("network_trcs.zig");
    var response = try pbResponse(3, 1);
    defer response.deinit(gpa);
    var s = try server.Server.start(.{ .status = 0, .message = response.items }, 1);

    const topo = try Topology.fromJson(
        \\{"isd_as": "1-ff00:0:111", "control_service": {"cs": {"addr": "127.0.0.1:1"}}, "border_routers": {}}
    );
    defer topo.release();
    topo.cs_addr = s.addr;
    var net = @import("network.zig").Network.init(topo);
    defer net.deinit();
    net.trcs = try network_trcs.TrcStore.create();
    try network_trcs.loadTrcs(net.trcs.?, "trcs");

    const segments = try segment.pathSegmentsLookup(&net, ia("1-ff00:0:111"), ia("1-ff00:0:110"));
    defer path_segment.freeSegments(segments);
    try testing.expectEqual(@as(usize, 0), segments.len);
    server.freeCaptured(try s.finish());
}
