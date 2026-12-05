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

//! Tests of `graph.zig`: the three tests of csnet (`tests/unit/control_plane/test_graph.c`) and the ones of rsnet.

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const Ia = @import("../ia.zig").Ia;
const SocketAddr = @import("../addr.zig").SocketAddr;
const AsEntry = @import("../common/as_entry.zig").AsEntry;
const PeerEntry = @import("../common/as_entry.zig").PeerEntry;
const PathSegment = @import("../common/path_segment.zig").PathSegment;
const HopField = @import("../common/hop_field.zig").HopField;
const Path = @import("../data_plane/path.zig").Path;
const PathHeader = @import("../data_plane/path.zig").PathHeader;
const Topology = @import("topology.zig").Topology;
const BorderRouter = @import("topology.zig").BorderRouter;
const IfId = @import("path_metadata.zig").IfId;
const graph = @import("graph.zig");

const gpa = sys.allocator;

fn parseIa(s: []const u8) !Ia {
    return Ia.parse(s);
}

const zero_addr: SocketAddr = .{ .ip = .{ .v4 = .{ 0, 0, 0, 0 } }, .port = 0 };

/// A topology with a single border router reachable via the interfaces. Release it with `release()`.
fn makeTopology(local_ia: Ia, ifids: []const IfId) !*Topology {
    const topology = try gpa.create(Topology);
    errdefer gpa.destroy(topology);
    const routers = try gpa.alloc(BorderRouter, 1);
    errdefer gpa.free(routers);
    routers[0] = .{ .ifids = try gpa.dupe(IfId, ifids), .addr = zero_addr };
    topology.* = .{
        .ia = local_ia,
        .local_core = false,
        .cs_addr = zero_addr,
        .local_addr_family = .inet,
        .border_routers = routers,
        .control_plane = &@import("control_service/control_service.zig").api,
    };
    return topology;
}

fn makeAsEntry(local: Ia, cons_ingress: u16, cons_egress: u16) AsEntry {
    return .{
        .local = local,
        .hop_entry = .{
            .hop_field = .{ .exp_time = 63, .cons_ingress = cons_ingress, .cons_egress = cons_egress },
            .ingress_mtu = 1400,
        },
        .mtu = 1400,
    };
}

fn makeSegment(segment_id: u16, entries: []const AsEntry) !PathSegment {
    return .{
        .info = .{ .timestamp = 1700000000, .segment_id = segment_id },
        .as_entries = try gpa.dupe(AsEntry, entries),
    };
}

/// A CORE segment directly connecting src to dst. `buildPaths` internally builds the edge from the last
/// as_entries slot to the first, so src goes at index 1 and dst at index 0.
fn makeDirectCoreSegment(src: Ia, dst: Ia, ifid: u16) !PathSegment {
    return makeSegment(1, &.{ makeAsEntry(dst, ifid, 0), makeAsEntry(src, 0, ifid) });
}

fn freePaths(paths: []Path) void {
    for (paths) |*p| p.deinit();
    gpa.free(paths);
}

test "graph_direct_core_path" {
    const src = try parseIa("1-ff00:0:110");
    const dst = try parseIa("1-ff00:0:111");
    const ifid = 100;

    const topo = try makeTopology(src, &.{ifid});
    defer topo.release();
    var segment = try makeDirectCoreSegment(src, dst, ifid);
    defer segment.deinit();

    const paths = try graph.buildPaths(src, dst, topo, &.{}, &.{segment}, &.{}, 0);
    defer freePaths(paths);

    try std.testing.expectEqual(@as(usize, 1), paths.len);
    const path = &paths[0];
    try std.testing.expectEqual(src, path.src);
    try std.testing.expectEqual(dst, path.dst);
    try std.testing.expectEqual(.scion, path.path_type);
    try std.testing.expectEqual(@as(u32, 1), path.weight);
    try std.testing.expectEqual(@as(usize, 2), path.metadata.?.interfaces.len);
}

// Regression test: hop fields with no interface IDs used to crash with a NULL deref. Such a path is now rejected,
// like any other search that yields no usable path.
test "graph_all_zero_hop_fields" {
    const src = try parseIa("1-ff00:0:110");
    const dst = try parseIa("1-ff00:0:111");

    const topo = try makeTopology(src, &.{100});
    defer topo.release();
    var segment = try makeDirectCoreSegment(src, dst, 0);
    defer segment.deinit();

    try std.testing.expectError(error.NoPaths, graph.buildPaths(src, dst, topo, &.{}, &.{segment}, &.{}, 0));
}

// With no segments at all, src never appears in the graph, so the whole call fails with NoPaths rather than just
// yielding an empty path list.
test "graph_no_segments" {
    const src = try parseIa("1-ff00:0:110");
    const dst = try parseIa("1-ff00:0:111");

    const topo = try makeTopology(src, &.{100});
    defer topo.release();

    try std.testing.expectError(error.NoPaths, graph.buildPaths(src, dst, topo, &.{}, &.{}, &.{}, 0));
}

test "segment_without_as_entries_is_an_error" {
    const src = try parseIa("1-ff00:0:110");
    const topo = try makeTopology(src, &.{100});
    defer topo.release();
    const empty: PathSegment = .{};
    try std.testing.expectError(error.Generic, graph.buildPaths(src, src, topo, &.{}, &.{empty}, &.{}, 0));
}

// up segment: leaf (111) -> core (110), down segment: core (110) -> leaf (112).
// AS entries are in construction order: the core first.
fn upAndDownSegments() !struct { up: PathSegment, down: PathSegment } {
    const core = try parseIa("1-ff00:0:110");
    const leaf_a = try parseIa("1-ff00:0:111");
    const leaf_b = try parseIa("1-ff00:0:112");
    const up = try makeSegment(7, &.{ makeAsEntry(core, 0, 11), makeAsEntry(leaf_a, 21, 0) });
    errdefer gpa.free(up.as_entries);
    const down = try makeSegment(9, &.{ makeAsEntry(core, 0, 12), makeAsEntry(leaf_b, 22, 0) });
    return .{ .up = up, .down = down };
}

test "up_and_down_path" {
    const leaf_a = try parseIa("1-ff00:0:111");
    const leaf_b = try parseIa("1-ff00:0:112");
    const core = try parseIa("1-ff00:0:110");
    const topo = try makeTopology(leaf_a, &.{21});
    defer topo.release();
    var segments = try upAndDownSegments();
    defer segments.up.deinit();
    defer segments.down.deinit();

    const paths = try graph.buildPaths(leaf_a, leaf_b, topo, &.{segments.up}, &.{}, &.{segments.down}, 0);
    defer freePaths(paths);

    try std.testing.expectEqual(@as(usize, 1), paths.len);
    const path = &paths[0];
    try std.testing.expectEqual(@as(u32, 2), path.weight);
    const meta = path.metadata.?;
    try std.testing.expectEqual(@as(u32, 1400), meta.mtu);
    const expected_ids = [_]u64{ 21, 11, 12, 22 };
    const expected_ias = [_]Ia{ leaf_a, core, core, leaf_b };
    try std.testing.expectEqual(@as(usize, 4), meta.interfaces.len);
    for (meta.interfaces, expected_ids, expected_ias) |interface, id, ia| {
        try std.testing.expectEqual(id, interface.id);
        try std.testing.expectEqual(ia, interface.ia);
    }
    try std.testing.expectEqualSlices(Ia, &.{ leaf_a, core, leaf_b }, meta.ases);
    try std.testing.expect(path.underlay_next_hop.?.eql(zero_addr));

    const header = try PathHeader.deserialize(path.raw);
    try std.testing.expectEqualSlices(u8, &.{ 2, 2, 0 }, &header.meta.seg_len);
    try std.testing.expectEqual(@as(usize, 2), header.infoFields().len);
    try std.testing.expect(!header.infoFields()[0].cons_dir);
    try std.testing.expect(header.infoFields()[1].cons_dir);
    try std.testing.expectEqual(@as(u32, 1700000000), header.infoFields()[0].timestamp);
    // Hop fields are in forwarding order: leaf A, core, core, leaf B
    const expected_hops = [_][2]u16{ .{ 21, 0 }, .{ 0, 11 }, .{ 0, 12 }, .{ 22, 0 } };
    try std.testing.expectEqual(@as(usize, 4), header.hopFields().len);
    for (header.hopFields(), expected_hops) |hop, expected| {
        try std.testing.expectEqual(expected[0], hop.cons_ingress);
        try std.testing.expectEqual(expected[1], hop.cons_egress);
    }
    // expiry: timestamp + (1 + 63) * 86400 / 256
    try std.testing.expectEqual(@as(i64, 1700000000 + 64 * 86400 / 256), meta.expiry);
}

test "peering_path_is_found_and_is_shorter" {
    // leaf A (111) and leaf B (112) peer. Both are below the core 110.
    const core = try parseIa("1-ff00:0:110");
    const leaf_a = try parseIa("1-ff00:0:111");
    const leaf_b = try parseIa("1-ff00:0:112");
    const topo = try makeTopology(leaf_a, &.{ 21, 31 });
    defer topo.release();

    var a_entry = makeAsEntry(leaf_a, 21, 0);
    a_entry.peer_entries = try gpa.dupe(PeerEntry, &.{.{
        .hop_field = .{ .exp_time = 63, .cons_ingress = 31, .cons_egress = 0 },
        .peer = leaf_b,
        .peer_interface = 32,
        .peer_mtu = 1300,
    }});
    var b_entry = makeAsEntry(leaf_b, 22, 0);
    b_entry.peer_entries = try gpa.dupe(PeerEntry, &.{.{
        .hop_field = .{ .exp_time = 63, .cons_ingress = 32, .cons_egress = 0 },
        .peer = leaf_a,
        .peer_interface = 31,
        .peer_mtu = 1300,
    }});
    var up = try makeSegment(7, &.{ makeAsEntry(core, 0, 11), a_entry });
    defer up.deinit();
    var down = try makeSegment(9, &.{ makeAsEntry(core, 0, 12), b_entry });
    defer down.deinit();

    const paths = try graph.buildPaths(leaf_a, leaf_b, topo, &.{up}, &.{}, &.{down}, 0);
    defer freePaths(paths);

    // The peering path (weight 1) is found; the path through the core (weight 2) is ordered after it.
    try std.testing.expectEqual(@as(usize, 2), paths.len);
    try std.testing.expectEqual(@as(u32, 1), paths[0].weight);
    try std.testing.expectEqual(@as(u32, 2), paths[1].weight);
    const meta = paths[0].metadata.?;
    try std.testing.expectEqual(@as(usize, 2), meta.interfaces.len);
    try std.testing.expectEqual(@as(u64, 31), meta.interfaces[0].id);
    try std.testing.expectEqual(@as(u64, 32), meta.interfaces[1].id);
    try std.testing.expectEqual(@as(u32, 1300), meta.mtu);
    const header = try PathHeader.deserialize(paths[0].raw);
    for (header.infoFields()) |info| try std.testing.expect(info.peer);
}

test "a segment with too many hop fields is skipped" {
    const src = try parseIa("1-ff00:0:110");
    const dst = try parseIa("1-ff00:0:111");
    const topo = try makeTopology(src, &.{100});
    defer topo.release();

    // 70 AS entries cannot be the hop fields of one segment of a SCION path
    const entries = try gpa.alloc(AsEntry, 70);
    defer gpa.free(entries);
    for (entries) |*e| e.* = makeAsEntry(src, 100, 100);
    entries[0] = makeAsEntry(dst, 100, 0);
    entries[69] = makeAsEntry(src, 0, 100);
    const segment: PathSegment = .{ .info = .{ .timestamp = 1700000000, .segment_id = 1 }, .as_entries = entries };

    try std.testing.expectError(error.NoPaths, graph.buildPaths(src, dst, topo, &.{}, &.{segment}, &.{}, 0));
}
