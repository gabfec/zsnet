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

//! Tests of `policy.zig`: the tests of csnet (`tests/unit/control_plane/test_policy.c`) and the ones of rsnet.

const std = @import("std");
const sys = @import("../sys.zig");
const Ia = @import("../ia.zig").Ia;
const PathCollection = @import("../common/path_collection.zig").PathCollection;
const Path = @import("../data_plane/path.zig").Path;
const PathInterface = @import("path_metadata.zig").PathInterface;
const PathMetadata = @import("path_metadata.zig").PathMetadata;
const policy = @import("policy.zig");
const PathPolicy = policy.PathPolicy;

const gpa = sys.allocator;

// A SCION path with interfaces_len interfaces (so interfaces_len / 2 + 1 hops) and no latency or bandwidth
// info. The weight identifies the path.
fn addPath(collection: *PathCollection, id: u32, interfaces_len: usize, mtu: u32) !void {
    var path = Path.init(Ia.fromRaw(0), Ia.fromRaw(0), .scion, &.{});
    path.weight = id;
    const interfaces = try gpa.alloc(PathInterface, interfaces_len);
    @memset(interfaces, .{ .id = 0, .ia = Ia.fromRaw(0) });
    path.metadata = .{ .interfaces = interfaces, .mtu = mtu };
    errdefer path.deinit();
    try collection.push(path);
}

fn findPath(collection: *PathCollection, id: u32) *Path {
    for (collection.items()) |p| if (p.weight == id) return p;
    unreachable;
}

// One entry per hop between consecutive interfaces. -1 marks the latency as unset.
fn setLatencies(collection: *PathCollection, id: u32, microseconds: []const i64) !void {
    const meta = &findPath(collection, id).metadata.?;
    const latencies = try gpa.alloc(?u64, microseconds.len);
    for (latencies, microseconds) |*l, us| l.* = if (us < 0) null else @as(u64, @intCast(us)) * std.time.ns_per_us;
    meta.latencies = latencies;
}

// One entry per hop between consecutive interfaces. 0 marks the bandwidth as unset.
fn setBandwidths(collection: *PathCollection, id: u32, bandwidths: []const u64) !void {
    const meta = &findPath(collection, id).metadata.?;
    const out = try gpa.alloc(?u64, bandwidths.len);
    for (out, bandwidths) |*o, b| o.* = if (b == 0) null else b;
    meta.bandwidths = out;
}

fn expectOrder(collection: *const PathCollection, expected: []const u32) !void {
    try std.testing.expectEqual(expected.len, collection.len());
    for (collection.items(), expected) |p, id| try std.testing.expectEqual(id, p.weight);
}

test "policy_least_hops" {
    var c = PathCollection.init();
    defer c.deinit();
    try addPath(&c, 4, 6, 1280);
    try addPath(&c, 2, 2, 1280);
    try addPath(&c, 3, 4, 1280);

    policy.least_hops.apply(&c);

    try expectOrder(&c, &.{ 2, 3, 4 });
}

test "policy_highest_mtu" {
    var c = PathCollection.init();
    defer c.deinit();
    try addPath(&c, 1, 2, 1280);
    try addPath(&c, 2, 2, 1500);
    try addPath(&c, 3, 2, 1400);

    policy.highest_mtu.apply(&c);

    try expectOrder(&c, &.{ 2, 3, 1 });
}

test "policy_highest_mtu_tie_prefers_fewer_hops" {
    var c = PathCollection.init();
    defer c.deinit();
    try addPath(&c, 3, 4, 1400);
    try addPath(&c, 2, 2, 1400);

    policy.highest_mtu.apply(&c);

    try expectOrder(&c, &.{ 2, 3 });
}

// Paths with a fully known latency come first, lowest total first. The rest follow, fewest hops first.
test "policy_lowest_latency" {
    var c = PathCollection.init();
    defer c.deinit();
    try addPath(&c, 1, 4, 1400); // slow
    try setLatencies(&c, 1, &.{ 10000, 10000, 10000 });
    try addPath(&c, 2, 4, 1400); // fast
    try setLatencies(&c, 2, &.{ 2000, 2000, 2000 });
    try addPath(&c, 3, 4, 1400); // partially known
    try setLatencies(&c, 3, &.{ 5000, -1, 5000 });
    try addPath(&c, 4, 2, 1400); // no latencies

    policy.lowest_latency.apply(&c);

    try expectOrder(&c, &.{ 2, 1, 4, 3 });
}

// Paths with a fully known bandwidth come first, highest bottleneck first. The rest follow, fewest hops first.
test "policy_highest_bandwidth" {
    var c = PathCollection.init();
    defer c.deinit();
    try addPath(&c, 1, 4, 1400); // bottleneck
    try setBandwidths(&c, 1, &.{ 1000, 500, 1000 });
    try addPath(&c, 2, 4, 1400); // wide
    try setBandwidths(&c, 2, &.{ 2000, 2000, 2000 });
    try addPath(&c, 3, 4, 1400); // partially known
    try setBandwidths(&c, 3, &.{ 800, 0, 800 });
    try addPath(&c, 4, 2, 1400); // no bandwidths

    policy.highest_bandwidth.apply(&c);

    try expectOrder(&c, &.{ 2, 1, 4, 3 });
}

test "policy_min_mtu" {
    var c = PathCollection.init();
    defer c.deinit();
    try addPath(&c, 1, 2, 1280);
    try addPath(&c, 2, 2, 1500);
    try addPath(&c, 3, 2, 1400);

    const mtu: u32 = 1400;
    policy.minMtu(&mtu).apply(&c);

    try expectOrder(&c, &.{ 2, 3 });
}

test "min_mtu is read when the policy is applied" {
    var c = PathCollection.init();
    defer c.deinit();
    try addPath(&c, 1, 2, 1280);
    try addPath(&c, 2, 2, 1500);
    try addPath(&c, 3, 2, 1400);

    var mtu: u32 = 1000;
    const p = policy.minMtu(&mtu);
    mtu = 1450;
    p.apply(&c);

    try expectOrder(&c, &.{2});
}

const KeepWeight = struct {
    fn hasWeight(ctx: ?*anyopaque, path: *Path) bool {
        const weight: *const u32 = @ptrCast(@alignCast(ctx.?));
        return path.weight == weight.*;
    }

    fn apply(ctx: ?*anyopaque, paths: *PathCollection) void {
        paths.retain(.{ .ctx = ctx, .func = hasWeight });
    }
};

test "a policy with its own function" {
    var c = PathCollection.init();
    defer c.deinit();
    try addPath(&c, 1, 2, 1280);
    try addPath(&c, 2, 2, 1500);
    const weight: u32 = 2;
    const p: PathPolicy = .{ .ctx = @constCast(&weight), .func = KeepWeight.apply };
    p.apply(&c);
    try expectOrder(&c, &.{2});
}

fn cPolicy(paths: *PathCollection, ctx: ?*anyopaque) callconv(.c) void {
    const calls: *u32 = @ptrCast(@alignCast(ctx.?));
    calls.* += 1;
    // The caller of `pop` owns the path
    if (paths.pop()) |path| {
        path.deinit();
        gpa.destroy(path);
    }
}

test "a C policy gets the live collection and its context" {
    var c = PathCollection.init();
    defer c.deinit();
    try addPath(&c, 1, 2, 1280);
    try addPath(&c, 2, 2, 1500);
    var calls: u32 = 0;
    const p: PathPolicy = .{ .ctx = &calls, .c_func = cPolicy };
    p.apply(&c);
    try std.testing.expectEqual(@as(u32, 1), calls);
    try expectOrder(&c, &.{1});
}
