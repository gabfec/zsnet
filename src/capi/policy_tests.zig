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

//! Tests of the C API of the policies: they are used the way a C program does.

const std = @import("std");
const sys = @import("../sys.zig");
const Ia = @import("../ia.zig").Ia;
const Path = @import("../data_plane/path.zig").Path;
const PathCollection = @import("../common/path_collection.zig").PathCollection;
const PathInterface = @import("../control_plane/path_metadata.zig").PathInterface;
const api = @import("policy.zig");

const gpa = sys.allocator;

fn addPath(collection: *PathCollection, id: u32, interfaces_len: usize, mtu: u32) !void {
    var path = Path.init(Ia.fromRaw(0), Ia.fromRaw(0), .scion, &.{});
    path.weight = id;
    const interfaces = try gpa.alloc(PathInterface, interfaces_len);
    @memset(interfaces, .{ .id = 0, .ia = Ia.fromRaw(0) });
    path.metadata = .{ .interfaces = interfaces, .mtu = mtu };
    errdefer path.deinit();
    try collection.push(path);
}

fn expectOrder(collection: *const PathCollection, expected: []const u32) !void {
    try std.testing.expectEqual(expected.len, collection.len());
    for (collection.items(), expected) |p, id| try std.testing.expectEqual(id, p.weight);
}

test "the built-in policies are C policies without a context" {
    var c = PathCollection.init();
    defer c.deinit();
    try addPath(&c, 4, 6, 1280);
    try addPath(&c, 2, 2, 1500);
    try addPath(&c, 3, 4, 1400);

    try std.testing.expect(api.scion_policy_least_hops.ctx == null);
    api.scion_policy_least_hops.func.?(&c, api.scion_policy_least_hops.ctx);
    try expectOrder(&c, &.{ 2, 3, 4 });

    api.scion_policy_highest_mtu.func.?(&c, null);
    try expectOrder(&c, &.{ 2, 3, 4 });

    // Without latency and bandwidth information the paths are ordered by their hops
    api.scion_policy_lowest_latency.func.?(&c, null);
    try expectOrder(&c, &.{ 2, 3, 4 });
    api.scion_policy_highest_bandwidth.func.?(&c, null);
    try expectOrder(&c, &.{ 2, 3, 4 });
}

test "scion_policy_min_mtu reads the MTU when it is applied" {
    var c = PathCollection.init();
    defer c.deinit();
    try addPath(&c, 1, 2, 1280);
    try addPath(&c, 2, 2, 1500);
    try addPath(&c, 3, 2, 1400);

    var mtu: u32 = 1000;
    const policy = api.scion_policy_min_mtu(&mtu);
    mtu = 1400;
    policy.func.?(&c, policy.ctx);

    try expectOrder(&c, &.{ 2, 3 });
}

test "adapt keeps the function and the context of a C policy" {
    var c = PathCollection.init();
    defer c.deinit();
    try addPath(&c, 1, 2, 1280);
    try addPath(&c, 2, 2, 1500);

    var mtu: u32 = 1400;
    const c_policy = api.scion_policy_min_mtu(&mtu);
    const adapted = api.adapt(&c_policy);
    adapted.apply(&c);
    try expectOrder(&c, &.{2});

    // A C policy without a function does nothing
    const none: @import("types.zig").ScionPolicy = .{ .func = null, .ctx = null };
    api.adapt(&none).apply(&c);
    try expectOrder(&c, &.{2});
}
