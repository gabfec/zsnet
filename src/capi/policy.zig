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

//! C API: path policies. Owner: PATHS.
//!
//! Exports (include/scion/scion_policy.h): scion_policy_highest_mtu, scion_policy_least_hops,
//! scion_policy_lowest_latency, scion_policy_highest_bandwidth (`export const` of `types.ScionPolicy`, whose
//! `func` are `callconv(.c)` functions that call the policies of `control_plane/policy.zig`), scion_policy_min_mtu.
//!
//! Also pub (for capi/socket.zig):
//!     pub fn adapt(policy: *const types.ScionPolicy) PathPolicy
//! The returned policy keeps the function and the context of the C struct (copied): the C policy receives the live
//! `*PathCollection`. Policies are applied with `PathPolicy.apply` (a C policy sets `c_func`, not `func`).

const std = @import("std");
const types = @import("types.zig");
const policy = @import("../control_plane/policy.zig");
const PathPolicy = policy.PathPolicy;
const PathCollection = @import("../common/path_collection.zig").PathCollection;

fn leastHops(paths: *PathCollection, _: ?*anyopaque) callconv(.c) void {
    policy.least_hops.apply(paths);
}

fn highestMtu(paths: *PathCollection, _: ?*anyopaque) callconv(.c) void {
    policy.highest_mtu.apply(paths);
}

fn lowestLatency(paths: *PathCollection, _: ?*anyopaque) callconv(.c) void {
    policy.lowest_latency.apply(paths);
}

fn highestBandwidth(paths: *PathCollection, _: ?*anyopaque) callconv(.c) void {
    policy.highest_bandwidth.apply(paths);
}

fn filterMinMtu(paths: *PathCollection, ctx: ?*anyopaque) callconv(.c) void {
    // The MTU is read when the policy is applied, like csnet does.
    const mtu: *const u32 = @ptrCast(@alignCast(ctx.?));
    policy.minMtu(mtu).apply(paths);
}

/// Prefers paths with few hops.
pub export const scion_policy_least_hops: types.ScionPolicy = .{ .func = &leastHops, .ctx = null };

/// Prefers paths with a high MTU.
pub export const scion_policy_highest_mtu: types.ScionPolicy = .{ .func = &highestMtu, .ctx = null };

/// Prefers paths with a low latency.
pub export const scion_policy_lowest_latency: types.ScionPolicy = .{ .func = &lowestLatency, .ctx = null };

/// Prefers paths with a high bandwidth.
pub export const scion_policy_highest_bandwidth: types.ScionPolicy = .{ .func = &highestBandwidth, .ctx = null };

/// Creates a policy that removes the paths with an MTU smaller than `*mtu`. The pointer must stay valid for as long
/// as the policy is used.
pub export fn scion_policy_min_mtu(mtu: *u32) callconv(.c) types.ScionPolicy {
    return .{ .func = &filterMinMtu, .ctx = mtu };
}

/// Wraps a C policy (copying the function and the context, like the C socket copies the struct) so that it can be
/// used like any other `PathPolicy`. A C policy without a function does nothing.
pub fn adapt(c_policy: *const types.ScionPolicy) PathPolicy {
    return .{ .ctx = c_policy.ctx, .c_func = c_policy.func };
}

test {
    _ = @import("policy_tests.zig");
}
