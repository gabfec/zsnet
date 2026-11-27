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

//! Path policies (csnet: lib/control_plane/policy.c): they decide which paths of a collection are allowed and in what
//! order, by removing and sorting the paths of the collection.

const std = @import("std");
const PathCollection = @import("../common/path_collection.zig").PathCollection;
const Comparator = @import("../common/path_collection.zig").Comparator;
const Predicate = @import("../common/path_collection.zig").Predicate;
const Path = @import("../data_plane/path.zig").Path;

/// The function of a C policy (`scion_policy_fn`).
pub const CPolicyFn = *const fn (paths: *PathCollection, ctx: ?*anyopaque) callconv(.c) void;

/// A path policy. `func` changes the collection in place. Always call `apply`: for C policies (`struct scion_policy`)
/// `capi/policy.zig` sets `c_func`, which receives the live collection and `ctx`, and `func` is not used.
pub const PathPolicy = struct {
    ctx: ?*anyopaque = null,
    func: *const fn (ctx: ?*anyopaque, paths: *PathCollection) void = unusedFunc,
    /// The function of a C policy. If it is set it is called instead of `func`.
    c_func: ?CPolicyFn = null,

    pub fn apply(self: PathPolicy, paths: *PathCollection) void {
        if (self.c_func) |f| return f(paths, self.ctx);
        self.func(self.ctx, paths);
    }
};

fn unusedFunc(_: ?*anyopaque, _: *PathCollection) void {}

/// Keeps the paths and sorts them by MTU, the highest first. Ties are broken by the number of hops (fewer first).
pub const highest_mtu: PathPolicy = .{ .func = highestMtu };
/// Sorts by the number of hops, the least first.
pub const least_hops: PathPolicy = .{ .func = leastHops };
/// Sorts by the sum of the known latencies, the lowest first. Paths whose latency is not completely known come
/// after the paths for which it is, ordered by the number of hops.
pub const lowest_latency: PathPolicy = .{ .func = lowestLatency };
/// Sorts by the lowest bandwidth on the path, the highest first. Paths whose bandwidth is not completely known come
/// after the paths for which it is, ordered by the number of hops (fewer hops first).
pub const highest_bandwidth: PathPolicy = .{ .func = highestBandwidth };

/// Removes the paths with an MTU below `mtu.*`. The pointer is not owned (like in `scion_policy_min_mtu`) and must
/// outlive the policy; the MTU is read when the policy is applied.
pub fn minMtu(mtu: *const u32) PathPolicy {
    return .{ .ctx = @constCast(mtu), .func = minMtuFn };
}

fn order(a: anytype, b: @TypeOf(a)) i32 {
    return if (a < b) -1 else if (a > b) 1 else 0;
}

fn compareHops(_: ?*anyopaque, a: *Path, b: *Path) i32 {
    return order(a.numHops(), b.numHops());
}

fn mtuOf(path: *const Path) u32 {
    return if (path.metadata) |m| m.mtu else 0;
}

fn compareMtu(_: ?*anyopaque, a: *Path, b: *Path) i32 {
    const result = order(mtuOf(a), mtuOf(b));
    // use hop count as secondary sorting criteria
    return if (result == 0) -order(a.numHops(), b.numHops()) else result;
}

/// The total latency of the path in ns, if the latency of every hop is known.
fn totalLatency(path: *const Path) ?u64 {
    const meta = path.metadata orelse return null;
    if (meta.latencies.len == 0) return null;
    var total: u64 = 0;
    for (0..meta.interfaces.len -| 1) |j| {
        // Set total latency to unknown if entry is missing
        if (j >= meta.latencies.len) return null;
        total +|= meta.latencies[j] orelse return null;
    }
    return total;
}

/// The smallest bandwidth on the path, if the bandwidth of every hop is known.
fn minBandwidth(path: *const Path) ?u64 {
    const meta = path.metadata orelse return null;
    if (meta.bandwidths.len == 0) return null;
    var min: u64 = std.math.maxInt(u64);
    for (0..meta.interfaces.len -| 1) |j| {
        if (j >= meta.bandwidths.len) return null;
        const bandwidth = meta.bandwidths[j] orelse return null;
        if (bandwidth == 0) return null;
        min = @min(min, bandwidth);
    }
    return if (min == std.math.maxInt(u64)) null else min;
}

fn compareLatency(_: ?*anyopaque, a: *Path, b: *Path) i32 {
    const one = totalLatency(a);
    const two = totalLatency(b);
    if (one != null and two != null) {
        const result = order(one.?, two.?);
        if (result != 0) return result;
    } else if (one != null) {
        return -1;
    } else if (two != null) {
        return 1;
    }
    // use hop count as secondary sorting criteria
    return order(a.numHops(), b.numHops());
}

fn compareBandwidth(_: ?*anyopaque, a: *Path, b: *Path) i32 {
    const one = minBandwidth(a);
    const two = minBandwidth(b);
    if (one != null and two != null) {
        const result = order(one.?, two.?);
        if (result != 0) return result;
    } else if (one != null) {
        return 1;
    } else if (two != null) {
        return -1;
    }
    // use hop count as secondary sorting criteria
    return -order(a.numHops(), b.numHops());
}

// A policy cannot report an error (`scion_policy_fn` returns void): the sort only fails when it runs out of memory,
// and then the order stays as it was.

fn leastHops(_: ?*anyopaque, paths: *PathCollection) void {
    paths.sortBy(.{ .func = compareHops, .ascending = true }) catch {};
}

fn highestMtu(_: ?*anyopaque, paths: *PathCollection) void {
    paths.sortBy(.{ .func = compareMtu, .ascending = false }) catch {};
}

fn lowestLatency(_: ?*anyopaque, paths: *PathCollection) void {
    paths.sortBy(.{ .func = compareLatency, .ascending = true }) catch {};
}

fn highestBandwidth(_: ?*anyopaque, paths: *PathCollection) void {
    paths.sortBy(.{ .func = compareBandwidth, .ascending = false }) catch {};
}

fn hasMinMtu(ctx: ?*anyopaque, path: *Path) bool {
    const min: *const u32 = @ptrCast(@alignCast(ctx.?));
    return mtuOf(path) >= min.*;
}

fn minMtuFn(ctx: ?*anyopaque, paths: *PathCollection) void {
    paths.retain(.{ .ctx = ctx, .func = hasMinMtu });
}

test {
    _ = @import("policy_tests.zig");
}
