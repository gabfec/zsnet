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

//! The tests of `selector.zig` and of the effect of SCMP errors on paths (csnet: tests/unit/data_plane/test_selector.c).

const std = @import("std");
const testing = std.testing;
const sys = @import("../sys.zig");
const Ia = @import("../ia.zig").Ia;
const Path = @import("path.zig").Path;
const PathCollection = @import("../common/path_collection.zig").PathCollection;
const scmp = @import("scmp.zig");
const selector = @import("selector.zig");
const ts = @import("test_support.zig");

const gpa = sys.allocator;
const Hop = ts.Hop;

// The interfaces of the paths, each hop with its AS. The paths from AS 1 to AS 3 pass through AS 2, 4 and 5.
const via_2 = [_]Hop{ .{ .ia = 1, .id = 1 }, .{ .ia = 2, .id = 1 }, .{ .ia = 2, .id = 2 }, .{ .ia = 3, .id = 1 } };
const via_2_other_interface = [_]Hop{ .{ .ia = 1, .id = 4 }, .{ .ia = 2, .id = 1 }, .{ .ia = 2, .id = 3 }, .{ .ia = 3, .id = 4 } };
const via_4 = [_]Hop{ .{ .ia = 1, .id = 2 }, .{ .ia = 4, .id = 1 }, .{ .ia = 4, .id = 2 }, .{ .ia = 3, .id = 2 } };
const via_5 = [_]Hop{ .{ .ia = 1, .id = 3 }, .{ .ia = 5, .id = 1 }, .{ .ia = 5, .id = 2 }, .{ .ia = 3, .id = 3 } };

fn threePaths() PathCollection {
    return ts.makeCollection(&.{ &via_2, &via_4, &via_5 });
}

fn select(paths: *PathCollection, current: ?*const Path) ?*Path {
    return selector.default_selector.select(paths, current);
}

fn at(paths: *const PathCollection, i: usize) *Path {
    return paths.items()[i];
}

test "selector_without_paths" {
    var paths: PathCollection = .{};
    try testing.expect(select(&paths, null) == null);
}

test "selector_uses_the_first_path" {
    var paths = threePaths();
    defer ts.freeCollection(&paths);
    try testing.expectEqual(at(&paths, 0), select(&paths, null).?);
}

test "selector_keeps_the_current_path" {
    var paths = threePaths();
    defer ts.freeCollection(&paths);
    try testing.expectEqual(at(&paths, 1), select(&paths, at(&paths, 1)).?);
    try testing.expectEqual(at(&paths, 2), select(&paths, at(&paths, 2)).?);
}

test "selector_switches_if_current_down" {
    var paths = threePaths();
    defer ts.freeCollection(&paths);
    scmp.markDown(&paths, &ts.externalInterfaceDown(2, 2));
    const chosen = select(&paths, at(&paths, 0)).?;
    try testing.expectEqual(at(&paths, 1), chosen);

    scmp.markDown(&paths, &ts.externalInterfaceDown(4, 1));
    try testing.expectEqual(at(&paths, 2), select(&paths, chosen).?);
}

test "selector_ignores_errors_of_other_paths" {
    var paths = threePaths();
    defer ts.freeCollection(&paths);
    // Not a path of the collection, and the wrong AS for the interface
    scmp.markDown(&paths, &ts.externalInterfaceDown(7, 1));
    scmp.markDown(&paths, &ts.externalInterfaceDown(3, 12));
    // A path that is not in use
    scmp.markDown(&paths, &ts.externalInterfaceDown(4, 1));
    try testing.expectEqual(at(&paths, 0), select(&paths, at(&paths, 0)).?);

    // The path that is down is skipped for a new choice
    scmp.markDown(&paths, &ts.externalInterfaceDown(2, 1));
    try testing.expectEqual(at(&paths, 2), select(&paths, at(&paths, 0)).?);
    try testing.expectEqual(at(&paths, 2), select(&paths, null).?);
}

test "selector_oldest_down_if_all_down" {
    var paths = threePaths();
    defer ts.freeCollection(&paths);
    scmp.markDown(&paths, &ts.externalInterfaceDown(4, 1));
    scmp.markDown(&paths, &ts.externalInterfaceDown(5, 1));
    scmp.markDown(&paths, &ts.externalInterfaceDown(2, 1));

    // The clock can be too coarse to tell the errors apart, so set when each path went down
    at(&paths, 1).down_since = 100;
    at(&paths, 2).down_since = 200;
    at(&paths, 0).down_since = 300;
    try testing.expectEqual(at(&paths, 1), select(&paths, at(&paths, 0)).?);

    // An error that affects a path again does not change when it went down
    scmp.markDown(&paths, &ts.externalInterfaceDown(4, 1));
    try testing.expectEqual(at(&paths, 1), select(&paths, at(&paths, 0)).?);
}

test "selector_internal_connectivity_down" {
    var paths = threePaths();
    defer ts.freeCollection(&paths);
    scmp.markDown(&paths, &ts.internalConnectivityDown(2, 1, 2));

    try testing.expect(at(&paths, 0).isDown());
    try testing.expect(!at(&paths, 1).isDown());
    try testing.expectEqual(at(&paths, 1), select(&paths, at(&paths, 0)).?);
}

test "path_is_affected_by_scmp_error" {
    var paths = threePaths();
    defer ts.freeCollection(&paths);
    var other_interface = ts.makePath(&via_2_other_interface);
    defer other_interface.deinit();

    var external = ts.externalInterfaceDown(2, 1);
    try testing.expect(scmp.pathIsAffected(at(&paths, 0), &external));
    try testing.expect(scmp.pathIsAffected(&other_interface, &external));
    try testing.expect(!scmp.pathIsAffected(at(&paths, 1), &external));

    // The interface 2 belongs to another AS on the other paths
    external = ts.externalInterfaceDown(4, 2);
    try testing.expect(!scmp.pathIsAffected(at(&paths, 0), &external));
    try testing.expect(scmp.pathIsAffected(at(&paths, 1), &external));

    // The path has to pass through the AS between both interfaces, in any direction
    var internal = ts.internalConnectivityDown(2, 1, 2);
    try testing.expect(scmp.pathIsAffected(at(&paths, 0), &internal));
    try testing.expect(!scmp.pathIsAffected(&other_interface, &internal));
    internal = ts.internalConnectivityDown(2, 2, 1);
    try testing.expect(scmp.pathIsAffected(at(&paths, 0), &internal));
    internal = ts.internalConnectivityDown(2, 2, 3);
    try testing.expect(!scmp.pathIsAffected(at(&paths, 0), &internal));
}

test "path_is_not_affected_by_other_errors" {
    var paths = threePaths();
    defer ts.freeCollection(&paths);

    var err: scmp.ScmpError = .{ .kind = .destination_unreachable };
    try testing.expect(!scmp.pathIsAffected(at(&paths, 0), &err));

    // A path without metadata, like the empty path
    var empty = Path.empty(Ia.fromRaw(1));
    err = ts.externalInterfaceDown(2, 1);
    try testing.expect(!scmp.pathIsAffected(&empty, &err));
}

test "carry_over_keeps_marks_and_current" {
    var old_paths = threePaths();
    defer ts.freeCollection(&old_paths);
    scmp.markDown(&old_paths, &ts.externalInterfaceDown(2, 1));
    const old_down_since = at(&old_paths, 0).down_since;
    const old_current = at(&old_paths, 1);

    // The same paths in another order, as new path objects
    var new_paths = ts.makeCollection(&.{ &via_5, &via_4, &via_2 });
    defer ts.freeCollection(&new_paths);

    try testing.expectEqual(1, new_paths.carryOver(&old_paths, old_current).?);
    try testing.expect(!at(&new_paths, 0).isDown());
    try testing.expect(!at(&new_paths, 1).isDown());
    try testing.expect(at(&new_paths, 2).isDown());
    try testing.expectEqual(old_down_since, at(&new_paths, 2).down_since);
}

test "carry_over_without_the_current_path" {
    var old_paths = threePaths();
    defer ts.freeCollection(&old_paths);
    const old_current = at(&old_paths, 1);

    // The path in use is not part of the new paths
    var new_paths = ts.makeCollection(&.{ &via_2, &via_5 });
    defer ts.freeCollection(&new_paths);

    try testing.expect(new_paths.carryOver(&old_paths, old_current) == null);
    try testing.expect(new_paths.carryOver(&old_paths, null) == null);
    var none: PathCollection = .{};
    try testing.expect(new_paths.carryOver(&none, null) == null);
}
