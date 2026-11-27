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

//! C API: path selectors. Owner: SOCKET.
//!
//! Exports: scion_selector_default (`export const` of `types.ScionSelector`, declared in lib/data_plane/selector.h of
//! csnet, not in the public headers, but exported by every implementation)
//!
//! Also pub (for capi/socket.zig):
//!     pub fn adapt(selector: *const types.ScionSelector) PathSelector

const std = @import("std");
const types = @import("types.zig");
const Path = @import("../data_plane/path.zig").Path;
const PathCollection = @import("../common/path_collection.zig").PathCollection;
const selector = @import("../data_plane/selector.zig");
const PathSelector = selector.PathSelector;

fn defaultSelect(paths: *PathCollection, current: ?*const Path, _: ?*anyopaque) callconv(.c) ?*Path {
    return selector.default_selector.select(paths, current);
}

/// The selector that keeps using the current path for as long as possible (see `selector.default_selector`).
export const scion_selector_default: types.ScionSelector = .{ .func = defaultSelect, .ctx = null };

fn callC(ctx: ?*anyopaque, paths: *PathCollection, current: ?*const Path) ?*Path {
    const c: *const types.ScionSelector = @ptrCast(@alignCast(ctx.?));
    const func = c.func orelse return selector.default_selector.select(paths, current);
    return func(paths, current, c.ctx);
}

/// Adapts a C selector. The selector keeps pointing to the C struct (the socket owns a copy of it, see
/// `Socket.c_selector`), and the C function gets the live collection and its paths. A selector without function is the
/// default selector.
pub fn adapt(c_selector: *const types.ScionSelector) PathSelector {
    if (c_selector.func == null) return selector.default_selector;
    return .{ .ctx = @constCast(c_selector), .func = callC };
}

test "default_selector_through_c_pointers" {
    const ts = @import("../data_plane/test_support.zig");
    const hops_a = [_]ts.Hop{ .{ .ia = 1, .id = 1 }, .{ .ia = 11, .id = 1 } };
    const hops_b = [_]ts.Hop{ .{ .ia = 1, .id = 2 }, .{ .ia = 12, .id = 1 } };
    const hops_c = [_]ts.Hop{ .{ .ia = 1, .id = 3 }, .{ .ia = 13, .id = 1 } };
    var paths = ts.makeCollection(&.{ &hops_a, &hops_b, &hops_c });
    defer ts.freeCollection(&paths);
    const first = paths.items()[0];
    const second = paths.items()[1];

    const func = scion_selector_default.func.?;
    try std.testing.expectEqual(first, func(&paths, null, scion_selector_default.ctx).?);
    try std.testing.expectEqual(second, func(&paths, second, scion_selector_default.ctx).?);
    var empty: PathCollection = .{};
    try std.testing.expect(func(&empty, null, null) == null);
}

fn pickLast(paths: *PathCollection, _: ?*const Path, ctx: ?*anyopaque) callconv(.c) ?*Path {
    const calls: *usize = @ptrCast(@alignCast(ctx.?));
    calls.* += 1;
    const items = paths.items();
    return if (items.len == 0) null else items[items.len - 1];
}

test "c_selector_is_called_with_its_context" {
    const ts = @import("../data_plane/test_support.zig");
    const hops_a = [_]ts.Hop{ .{ .ia = 1, .id = 1 }, .{ .ia = 11, .id = 1 } };
    const hops_b = [_]ts.Hop{ .{ .ia = 1, .id = 2 }, .{ .ia = 12, .id = 1 } };
    var paths = ts.makeCollection(&.{ &hops_a, &hops_b });
    defer ts.freeCollection(&paths);

    var calls: usize = 0;
    const c: types.ScionSelector = .{ .func = pickLast, .ctx = &calls };
    const adapted = adapt(&c);
    try std.testing.expectEqual(paths.items()[1], adapted.select(&paths, null).?);
    try std.testing.expectEqual(1, calls);

    // A selector without a function is the default selector
    const none: types.ScionSelector = .{ .func = null, .ctx = null };
    try std.testing.expectEqual(paths.items()[0], adapt(&none).select(&paths, null).?);
}
