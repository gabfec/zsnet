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

//! Tests of the C API of paths and path collections: they are used the way a C program does.

const std = @import("std");
const sys = @import("../sys.zig");
const types = @import("types.zig");
const Ia = @import("../ia.zig").Ia;
const AsEntry = @import("../common/as_entry.zig").AsEntry;
const LatencyInfo = @import("../common/as_entry.zig").LatencyInfo;
const BandwidthInfo = @import("../common/as_entry.zig").BandwidthInfo;
const StaticInfoExtension = @import("../common/as_entry.zig").StaticInfoExtension;
const Path = @import("../data_plane/path.zig").Path;
const PathHeader = @import("../data_plane/path.zig").PathHeader;
const PathCollection = @import("../common/path_collection.zig").PathCollection;
const path_metadata = @import("../control_plane/path_metadata.zig");
const PathMetadata = path_metadata.PathMetadata;
const PathInterface = path_metadata.PathInterface;
const api = @import("path.zig");

const gpa = sys.allocator;

fn ia(s: []const u8) !Ia {
    return Ia.parse(s);
}

/// A SCION path with the interfaces as metadata, allocated like the paths the library hands out.
fn newPath(weight: u32, interfaces: []const PathInterface, mtu: u32) !*Path {
    const path = try gpa.create(Path);
    path.* = Path.init(Ia.fromRaw(0), Ia.fromRaw(0), .scion, &.{});
    path.weight = weight;
    path.metadata = .{ .interfaces = try gpa.dupe(PathInterface, interfaces), .mtu = mtu };
    return path;
}

fn threeAses() ![4]PathInterface {
    const as1 = try ia("1-ff00:0:110");
    const as2 = try ia("1-ff00:0:111");
    const as3 = try ia("1-ff00:0:112");
    return .{
        .{ .ia = as1, .id = 100 },
        .{ .ia = as2, .id = 101 },
        .{ .ia = as2, .id = 102 },
        .{ .ia = as3, .id = 103 },
    };
}

/// The text of `Path.format` or `PathCollection.format`, which `scion_path_print` and `scion_path_collection_print` print.
fn text(value: anytype, aw: *std.Io.Writer.Allocating) ![]const u8 {
    try aw.writer.print("{f}", .{value});
    return aw.written();
}

test "numhops, is_down and free" {
    const interfaces = try threeAses();
    const path = try newPath(1, &interfaces, 1400);
    defer api.scion_path_free(path);

    try std.testing.expectEqual(@as(usize, 3), api.scion_path_get_numhops(path));
    try std.testing.expect(!api.scion_path_is_down(path));
    path.down_since = 5;
    try std.testing.expect(api.scion_path_is_down(path));

    const empty = try gpa.create(Path);
    empty.* = Path.empty(Ia.fromRaw(1));
    defer api.scion_path_free(empty);
    try std.testing.expectEqual(@as(usize, 0), api.scion_path_get_numhops(empty));

    // Freeing NULL is fine
    api.scion_path_free(null);
}

test "reverse and router alert of a path with a header" {
    var header: PathHeader = .{};
    header.meta.seg_len = .{ 2, 0, 0 };
    header.num_infos = 1;
    header.info_buf[0] = .{ .cons_dir = true, .seg_id = 7, .timestamp = 1700000000 };
    header.num_hops = 2;
    header.hop_buf[0] = .{ .cons_ingress = 0, .cons_egress = 5, .exp_time = 63 };
    header.hop_buf[1] = .{ .cons_ingress = 6, .cons_egress = 0, .exp_time = 63 };
    const raw = try gpa.alloc(u8, header.serializedLen());
    header.serializeInto(raw);

    const path = try gpa.create(Path);
    defer api.scion_path_free(path);
    path.* = Path.init(try ia("1-ff00:0:110"), try ia("1-ff00:0:111"), .scion, raw);

    try std.testing.expectEqual(@as(c_int, 0), api.scion_path_set_router_alert(path, 0));
    try std.testing.expectEqual(@as(c_int, 0), api.scion_path_reverse(path));
    try std.testing.expectEqual(try ia("1-ff00:0:111"), path.src);
    try std.testing.expectEqual(try ia("1-ff00:0:110"), path.dst);

    // An empty path has no router to alert
    const empty = try gpa.create(Path);
    defer api.scion_path_free(empty);
    empty.* = Path.empty(Ia.fromRaw(1));
    try std.testing.expect(api.scion_path_set_router_alert(empty, 0) != 0);
}

test "text of a path" {
    const interfaces = try threeAses();
    const path = try newPath(1, &interfaces, 1400);
    defer api.scion_path_free(path);
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();

    try std.testing.expectEqualStrings(
        "Hops: [1-ff00:0:110 100>101 1-ff00:0:111 102>103 1-ff00:0:112] MTU: 1400\n",
        try text(path, &aw),
    );

    const two = try newPath(2, interfaces[0..2], 1280);
    defer api.scion_path_free(two);
    aw.clearRetainingCapacity();
    try std.testing.expectEqualStrings("Hops: [1-ff00:0:110 100>101 1-ff00:0:111] MTU: 1280\n", try text(two, &aw));

    var empty = Path.empty(Ia.fromRaw(1));
    aw.clearRetainingCapacity();
    try std.testing.expectEqualStrings("Hops: Empty Path\n", try text(&empty, &aw));

    // The path of a received packet has no metadata and prints nothing
    var received = Path.init(Ia.fromRaw(1), Ia.fromRaw(2), .scion, &.{});
    aw.clearRetainingCapacity();
    try std.testing.expectEqualStrings("", try text(&received, &aw));
}

test "text of a collection" {
    const interfaces = try threeAses();
    var c = PathCollection.init();
    defer c.deinit();
    try c.push(Path.empty(Ia.fromRaw(1)));
    for ([_]u32{ 1, 2 }) |weight| {
        const path = try newPath(weight, &interfaces, 1400);
        defer gpa.destroy(path);
        try c.push(path.*);
    }
    try c.push(Path.init(Ia.fromRaw(1), Ia.fromRaw(2), .scion, &.{})); // no metadata
    {
        const path = try newPath(5, interfaces[0..2], 1280);
        defer gpa.destroy(path);
        try c.push(path.*);
    }

    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    const out = try text(&c, &aw);

    const three = "Hops: [1-ff00:0:110 100>101 1-ff00:0:111 102>103 1-ff00:0:112] MTU: 1400\n";
    try std.testing.expect(std.mem.startsWith(u8, out, "Available paths:\n0 Hops:\n[0]:  Hops: Empty Path\n3 Hops:\n[1]:  " ++ three ++ "[2]:  " ++ three ++ "[3]: Path priniting unavailable due to missing metadata."));
    try std.testing.expect(std.mem.endsWith(u8, out, "[4]:  Hops: [1-ff00:0:110 100>101 1-ff00:0:111] MTU: 1280\n"));

    var none = PathCollection.init();
    defer none.deinit();
    aw.clearRetainingCapacity();
    try std.testing.expectEqualStrings("", try text(&none, &aw));
}

test "the C layout of the metadata" {
    const interfaces = try threeAses();
    var as2_entry: AsEntry = .{ .local = interfaces[1].ia, .mtu = 1400 };
    as2_entry.hop_entry.hop_field.cons_egress = 102;
    var si: StaticInfoExtension = .{};
    var latency: LatencyInfo = .{};
    try latency.intra.put(gpa, 101, 5_000_000);
    si.latency = latency;
    var bandwidth: BandwidthInfo = .{};
    try bandwidth.intra.put(gpa, 101, 1000);
    si.bandwidth = bandwidth;
    try si.internal_hops.put(gpa, 101, 3);
    try si.geo.put(gpa, 102, .{ .latitude = 47.5, .longitude = 8.5, .address = try gpa.dupe(u8, "Zurich") });
    try si.link_type.put(gpa, 101, .direct);
    si.note = try gpa.dupe(u8, "hello from AS2");
    as2_entry.extensions.static_info = si;
    defer as2_entry.deinit();
    var as1_entry: AsEntry = .{ .local = interfaces[0].ia, .mtu = 1400 };
    as1_entry.hop_entry.hop_field.cons_egress = 100;
    var as3_entry: AsEntry = .{ .local = interfaces[3].ia, .mtu = 1400 };
    const refs = [_]*const AsEntry{ &as1_entry, &as2_entry, &as3_entry };

    const path = try gpa.create(Path);
    defer api.scion_path_free(path);
    path.* = Path.init(Ia.fromRaw(0), Ia.fromRaw(0), .scion, &.{});
    path.metadata = try PathMetadata.collect(&interfaces, &refs, 1400, 1700000000);

    const m = api.scion_path_get_metadata(path).?;
    try std.testing.expectEqual(@as(u32, 1400), m.mtu);
    try std.testing.expectEqual(@as(i64, 1700000000), m.expiry);
    try std.testing.expectEqual(@as(usize, 3), m.ases_len);
    try std.testing.expectEqual((try ia("1-ff00:0:112")).raw(), m.ases.?[2]);
    try std.testing.expectEqual(@as(usize, 4), m.interfaces_len);
    try std.testing.expectEqual(@as(u64, 101), m.interfaces.?[1].id);
    try std.testing.expectEqual((try ia("1-ff00:0:111")).raw(), m.interfaces.?[1].ia);

    // unset latencies are {0, -1}, unset bandwidths and internal hops 0
    try std.testing.expectEqual(@as(@TypeOf(m.latencies.?[0].sec), 0), m.latencies.?[0].sec);
    try std.testing.expectEqual(@as(@TypeOf(m.latencies.?[0].usec), -1), m.latencies.?[0].usec);
    try std.testing.expectEqual(@as(@TypeOf(m.latencies.?[1].usec), 5000), m.latencies.?[1].usec);
    try std.testing.expectEqual(@as(@TypeOf(m.latencies.?[1].sec), 0), m.latencies.?[1].sec);
    try std.testing.expectEqual(@as(@TypeOf(m.latencies.?[2].usec), -1), m.latencies.?[2].usec);
    try std.testing.expectEqualSlices(u64, &.{ 0, 1000, 0 }, m.bandwidths.?[0..3]);
    try std.testing.expectEqual(@as(u32, 3), m.internal_hops.?[0]);
    try std.testing.expectEqualSlices(u32, &.{ 1, 0 }, m.link_types.?[0..2]);

    // unset geo is {NaN, NaN, NULL}
    try std.testing.expect(std.math.isNan(m.geo.?[0].latitude));
    try std.testing.expect(std.math.isNan(m.geo.?[0].longitude));
    try std.testing.expect(m.geo.?[0].address == null);
    try std.testing.expectEqual(@as(f32, 47.5), m.geo.?[2].latitude);
    try std.testing.expectEqualStrings("Zurich", std.mem.span(m.geo.?[2].address.?));

    try std.testing.expectEqualStrings("", std.mem.span(m.notes.?[0].?));
    try std.testing.expectEqualStrings("hello from AS2", std.mem.span(m.notes.?[1].?));

    // The pointer stays valid, the metadata is built once
    try std.testing.expectEqual(m, api.scion_path_get_metadata(path).?);
}

test "a path without metadata or with empty metadata" {
    const path = try gpa.create(Path);
    defer api.scion_path_free(path);
    path.* = Path.init(Ia.fromRaw(0), Ia.fromRaw(0), .scion, &.{});
    try std.testing.expect(api.scion_path_get_metadata(path) == null);

    path.metadata = .{ .mtu = 1280 };
    const m = api.scion_path_get_metadata(path).?;
    try std.testing.expectEqual(@as(u32, 1280), m.mtu);
    try std.testing.expect(m.ases == null and m.interfaces == null and m.latencies == null and m.notes == null);
}

fn byWeight(a: *Path, b: *Path, _: ?*anyopaque) callconv(.c) c_int {
    return @as(c_int, @intCast(a.weight)) - @as(c_int, @intCast(b.weight));
}

fn hasWeight(path: *Path, ctx: ?*anyopaque) callconv(.c) bool {
    const weight: *const u32 = @ptrCast(@alignCast(ctx.?));
    return path.weight == weight.*;
}

fn isEven(path: *Path, _: ?*anyopaque) callconv(.c) bool {
    return path.weight % 2 == 0;
}

fn weights(c: *const PathCollection, buf: []u32) []const u32 {
    for (c.items(), 0..) |p, i| buf[i] = p.weight;
    return buf[0..c.len()];
}

test "the functions of a path collection" {
    const interfaces = try threeAses();
    const handle = try gpa.create(PathCollection);
    handle.* = PathCollection.init();
    defer api.scion_path_collection_free(handle);
    for ([_]u32{ 3, 1, 4, 2 }) |weight| {
        const path = try newPath(weight, interfaces[0..2], 1400);
        defer gpa.destroy(path);
        try handle.push(path.*);
    }
    var buf: [8]u32 = undefined;

    try std.testing.expectEqual(@as(usize, 4), api.scion_path_collection_size(handle));
    try std.testing.expectEqual(@as(u32, 3), api.scion_path_collection_first(handle).?.weight);

    api.scion_path_collection_sort(handle, .{ .func = byWeight, .ctx = null, .ascending = true });
    try std.testing.expectEqualSlices(u32, &.{ 1, 2, 3, 4 }, weights(handle, &buf));
    api.scion_path_collection_sort(handle, .{ .func = byWeight, .ctx = null, .ascending = false });
    try std.testing.expectEqualSlices(u32, &.{ 4, 3, 2, 1 }, weights(handle, &buf));
    // A comparator without a function does nothing
    api.scion_path_collection_sort(handle, .{ .func = null, .ctx = null, .ascending = true });
    try std.testing.expectEqualSlices(u32, &.{ 4, 3, 2, 1 }, weights(handle, &buf));

    var wanted: u32 = 2;
    const found = api.scion_path_collection_find(handle, .{ .func = hasWeight, .ctx = &wanted }).?;
    try std.testing.expectEqual(@as(u32, 2), found.weight);
    try std.testing.expect(found == handle.items()[2]);
    wanted = 9;
    try std.testing.expect(api.scion_path_collection_find(handle, .{ .func = hasWeight, .ctx = &wanted }) == null);
    try std.testing.expect(api.scion_path_collection_find(handle, .{ .func = null, .ctx = null }) == null);

    api.scion_path_collection_filter(handle, .{ .func = isEven, .ctx = null });
    try std.testing.expectEqualSlices(u32, &.{ 4, 2 }, weights(handle, &buf));
    api.scion_path_collection_filter(handle, .{ .func = null, .ctx = null });
    try std.testing.expectEqual(@as(usize, 2), api.scion_path_collection_size(handle));

    var len: usize = 0;
    const array = api.scion_path_collection_as_array(handle, &len).?;
    defer sys.cFree(@ptrCast(array));
    try std.testing.expectEqual(@as(usize, 2), len);
    try std.testing.expect(array[0] == handle.items()[0] and array[1] == handle.items()[1]);

    // pop removes the first path, which the caller frees
    const popped = api.scion_path_collection_pop(handle).?;
    try std.testing.expectEqual(@as(u32, 4), popped.weight);
    api.scion_path_free(popped);
    try std.testing.expectEqual(@as(usize, 1), api.scion_path_collection_size(handle));
}

test "an empty collection" {
    const handle = try gpa.create(PathCollection);
    handle.* = PathCollection.init();
    defer api.scion_path_collection_free(handle);

    try std.testing.expectEqual(@as(usize, 0), api.scion_path_collection_size(handle));
    try std.testing.expect(api.scion_path_collection_first(handle) == null);
    try std.testing.expect(api.scion_path_collection_pop(handle) == null);
    var len: usize = 99;
    const array = api.scion_path_collection_as_array(handle, &len);
    try std.testing.expect(array != null);
    sys.cFree(if (array) |a| @ptrCast(a) else null);
    try std.testing.expectEqual(@as(usize, 0), len);
    api.scion_path_collection_free(null);
}
