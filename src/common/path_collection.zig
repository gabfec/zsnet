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

//! A list of paths (csnet: lib/common/path_collection.c). The paths are individually heap allocated, so that their
//! addresses are stable: a `*Path` is the C handle `struct scion_path *` for as long as the path is in the collection.

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const Path = @import("../data_plane/path.zig").Path;

const gpa = sys.allocator;

/// Decides about a path (`scion_path_predicate`).
pub const Predicate = struct {
    ctx: ?*anyopaque = null,
    func: *const fn (ctx: ?*anyopaque, path: *Path) bool,

    pub fn call(self: Predicate, path: *Path) bool {
        return self.func(self.ctx, path);
    }
};

/// Compares two paths like `strcmp` (`scion_path_comparator`): negative, zero or positive.
pub const Comparator = struct {
    ctx: ?*anyopaque = null,
    func: *const fn (ctx: ?*anyopaque, a: *Path, b: *Path) i32,
    ascending: bool = true,
};

pub const PathCollection = struct {
    /// Every element was created with `gpa.create(Path)`.
    paths: std.ArrayList(*Path) = .empty,

    pub fn init() PathCollection {
        return .{};
    }

    /// Frees the paths and the collection's list.
    pub fn deinit(self: *PathCollection) void {
        for (self.paths.items) |path| destroyPath(path);
        self.paths.deinit(gpa);
        self.* = .{};
    }

    /// Takes over a slice of paths allocated with `gpa.alloc(Path, n)` (as returned by `graph.buildPaths`): every
    /// path is moved to its own allocation and the slice is freed. On `error.OutOfMemory` everything is freed.
    pub fn fromPaths(paths: []Path) Error!PathCollection {
        var collection: PathCollection = .{};
        errdefer {
            collection.deinit();
            // The paths that were not moved yet
            for (paths[collection.paths.items.len..]) |*p| p.deinit();
            gpa.free(paths);
        }
        try collection.paths.ensureTotalCapacityPrecise(gpa, paths.len);
        for (paths) |path| {
            const boxed = try gpa.create(Path);
            boxed.* = path;
            collection.paths.appendAssumeCapacity(boxed);
        }
        gpa.free(paths);
        return collection;
    }

    /// Moves the path into a new allocation at the end of the collection. On `error.OutOfMemory` the caller still
    /// owns the path.
    pub fn push(self: *PathCollection, path: Path) Error!void {
        const boxed = try gpa.create(Path);
        errdefer gpa.destroy(boxed);
        try self.paths.append(gpa, boxed);
        boxed.* = path;
    }

    pub fn len(self: *const PathCollection) usize {
        return self.paths.items.len;
    }

    /// The paths in order. The slice is invalidated by `push`, `pop`, `remove`, `sortBy` and `retain`.
    pub fn items(self: *const PathCollection) []*Path {
        return self.paths.items;
    }

    pub fn get(self: *const PathCollection, index: usize) ?*Path {
        return if (index < self.paths.items.len) self.paths.items[index] else null;
    }

    pub fn first(self: *const PathCollection) ?*Path {
        return self.get(0);
    }

    /// Removes and returns the last path; the caller owns it (`path.deinit()` and `gpa.destroy(path)`).
    pub fn pop(self: *PathCollection) ?*Path {
        return self.paths.pop();
    }

    /// Removes and returns the path at `index`; the caller owns it.
    pub fn remove(self: *PathCollection, index: usize) ?*Path {
        if (index >= self.paths.items.len) return null;
        return self.paths.orderedRemove(index);
    }

    /// The first path for which the predicate is true.
    pub fn find(self: *const PathCollection, predicate: Predicate) ?*Path {
        for (self.paths.items) |path| {
            if (predicate.call(path)) return path;
        }
        return null;
    }

    pub fn position(self: *const PathCollection, predicate: Predicate) ?usize {
        for (self.paths.items, 0..) |path, i| {
            if (predicate.call(path)) return i;
        }
        return null;
    }

    /// Sorts the paths with the merge sort of csnet (`scion_list_sort`), so that the order of paths that compare equal
    /// is the one of the C library: the comparator is applied as given if `ascending` is true, reversed otherwise.
    /// The collection is unchanged on `error.OutOfMemory`.
    pub fn sortBy(self: *PathCollection, comparator: Comparator) Error!void {
        const n = self.paths.items.len;
        if (n < 2) return;
        const tmp = try gpa.alloc(*Path, n);
        defer gpa.free(tmp);
        mergeSort(self.paths.items, tmp, comparator);
    }

    /// Keeps only the paths for which the predicate is true; the others are freed.
    pub fn retain(self: *PathCollection, predicate: Predicate) void {
        var kept: usize = 0;
        for (self.paths.items) |path| {
            if (predicate.call(path)) {
                self.paths.items[kept] = path;
                kept += 1;
            } else {
                destroyPath(path);
            }
        }
        self.paths.shrinkRetainingCapacity(kept);
    }

    /// Takes over the down marks of the old paths to the paths that are the same (`Path.isSame`). Returns the index of
    /// the new path that is the same as `old_current`.
    pub fn carryOver(self: *PathCollection, old: *const PathCollection, old_current: ?*const Path) ?usize {
        var new_current: ?usize = null;
        for (self.paths.items, 0..) |new_path, i| {
            for (old.paths.items) |old_path| {
                if (new_path.isSame(old_path)) {
                    new_path.down_since = old_path.down_since;
                    if (old_current == old_path) new_current = i;
                    break;
                }
            }
        }
        return new_current;
    }

    /// The text of `scion_path_collection_print` (`{f}`): "Available paths:" and the paths (`Path.format`) grouped by
    /// their number of hops; nothing for an empty collection.
    pub fn format(self: *const PathCollection, w: *std.Io.Writer) std.Io.Writer.Error!void {
        if (self.len() == 0) return;
        try w.writeAll("Available paths:\n");
        var length: usize = 0;
        for (self.items(), 0..) |path, i| {
            if (path.path_type == .empty) {
                if (i == 0) try w.writeAll("0 Hops:\n");
            } else {
                const has_interfaces = if (path.metadata) |m| m.interfaces.len > 0 else false;
                if (!has_interfaces) {
                    try w.print("[{d}]: Path priniting unavailable due to missing metadata.                     (IMPORTANT: deserialized paths can never be printed as the metadata is never present)\n", .{i});
                    continue;
                }
                const current_length = path.numHops();
                if (current_length > length) {
                    length = current_length;
                    try w.print("{d} Hops:\n", .{length});
                }
            }
            try w.print("[{d}]:  {f}", .{ i, path });
        }
    }
};

fn destroyPath(path: *Path) void {
    path.deinit();
    gpa.destroy(path);
}

// The merge sort of csnet's list: the left half has ceil(n / 2) elements, and on a tie the right element goes first.
fn mergeSort(items: []*Path, tmp: []*Path, comparator: Comparator) void {
    if (items.len <= 1) return;
    const mid = (items.len + 1) / 2;
    mergeSort(items[0..mid], tmp[0..mid], comparator);
    mergeSort(items[mid..], tmp[mid..], comparator);

    var i: usize = 0;
    var j: usize = mid;
    var k: usize = 0;
    while (i < mid and j < items.len) : (k += 1) {
        const c = comparator.func(comparator.ctx, items[i], items[j]);
        // if left < right and ascending or left > right and descending
        if ((c < 0 and comparator.ascending) or (c > 0 and !comparator.ascending)) {
            tmp[k] = items[i];
            i += 1;
        } else {
            tmp[k] = items[j];
            j += 1;
        }
    }
    while (i < mid) : ({
        i += 1;
        k += 1;
    }) tmp[k] = items[i];
    while (j < items.len) : ({
        j += 1;
        k += 1;
    }) tmp[k] = items[j];
    @memcpy(items, tmp[0..items.len]);
}

// ---------------------------------------------------------------------------------------------------------------
// Tests (those of rsnet's common/path_collection.rs, and the tie order of csnet's list sort)

const Ia = @import("../ia.zig").Ia;

fn testPath(weight: u32) Path {
    var p = Path.init(Ia.fromRaw(1), Ia.fromRaw(2), .scion, &.{});
    p.weight = weight;
    return p;
}

fn testCollection(weights: []const u32) !PathCollection {
    var c: PathCollection = .init();
    errdefer c.deinit();
    for (weights) |w| try c.push(testPath(w));
    return c;
}

fn expectWeights(c: *const PathCollection, expected: []const u32) !void {
    try std.testing.expectEqual(expected.len, c.len());
    for (c.items(), expected) |p, w| try std.testing.expectEqual(w, p.weight);
}

fn byWeight(_: ?*anyopaque, a: *Path, b: *Path) i32 {
    return if (a.weight < b.weight) -1 else if (a.weight > b.weight) 1 else 0;
}

/// Orders by the tens only, so that paths with the same tens compare equal.
fn byTens(_: ?*anyopaque, a: *Path, b: *Path) i32 {
    const x = a.weight / 10;
    const y = b.weight / 10;
    return if (x < y) -1 else if (x > y) 1 else 0;
}

fn weightIs(ctx: ?*anyopaque, p: *Path) bool {
    const w: *const u32 = @ptrCast(@alignCast(ctx.?));
    return p.weight == w.*;
}

fn weightIsNot2(_: ?*anyopaque, p: *Path) bool {
    return p.weight != 2;
}

test "basic_ops" {
    var c = try testCollection(&.{ 3, 1, 2 });
    defer c.deinit();
    try std.testing.expectEqual(@as(usize, 3), c.len());
    try std.testing.expectEqual(@as(u32, 3), c.first().?.weight);
    var w: u32 = 1;
    try std.testing.expectEqual(@as(u32, 1), c.find(.{ .ctx = &w, .func = weightIs }).?.weight);
    try std.testing.expectEqual(@as(?usize, 1), c.position(.{ .ctx = &w, .func = weightIs }));
    w = 9;
    try std.testing.expect(c.find(.{ .ctx = &w, .func = weightIs }) == null);
    try std.testing.expect(c.position(.{ .ctx = &w, .func = weightIs }) == null);
    const last = c.pop().?;
    try std.testing.expectEqual(@as(u32, 2), last.weight);
    destroyPath(last);
    try std.testing.expectEqual(@as(usize, 2), c.len());
    try std.testing.expect(c.get(2) == null);
    const removed = c.remove(0).?;
    try std.testing.expectEqual(@as(u32, 3), removed.weight);
    destroyPath(removed);
    try std.testing.expect(c.remove(5) == null);
    try expectWeights(&c, &.{1});
}

test "sort_and_filter" {
    var c = try testCollection(&.{ 3, 1, 2 });
    defer c.deinit();
    try c.sortBy(.{ .func = byWeight, .ascending = true });
    try expectWeights(&c, &.{ 1, 2, 3 });
    try c.sortBy(.{ .func = byWeight, .ascending = false });
    try expectWeights(&c, &.{ 3, 2, 1 });
    c.retain(.{ .func = weightIsNot2 });
    try expectWeights(&c, &.{ 3, 1 });
}

test "pointers_stay_stable_when_sorting" {
    var c = try testCollection(&.{ 3, 1, 2 });
    defer c.deinit();
    const before = [3]*Path{ c.items()[0], c.items()[1], c.items()[2] };
    try c.sortBy(.{ .func = byWeight });
    try std.testing.expectEqual(before[1], c.items()[0]);
    try std.testing.expectEqual(before[2], c.items()[1]);
    try std.testing.expectEqual(before[0], c.items()[2]);
}

test "sort_tie_order_of_csnet" {
    // 5 elements: the left half has 3. Paths with the same tens compare equal, and on a tie the right one goes first.
    var c = try testCollection(&.{ 11, 12, 13, 14, 15 });
    defer c.deinit();
    try c.sortBy(.{ .func = byTens });
    // The merge takes the right element on every tie, so equal elements come out reversed, as with the C
    // implementation (expected values computed with a model of csnet's merge sort)
    try expectWeights(&c, &.{ 15, 14, 13, 12, 11 });

    var d = try testCollection(&.{ 21, 12, 23, 14, 25, 16, 27 });
    defer d.deinit();
    try d.sortBy(.{ .func = byTens, .ascending = false });
    try expectWeights(&d, &.{ 27, 25, 23, 21, 16, 14, 12 });
}

test "sort_tie_order_mixed" {
    // Expected orders computed with a model of csnet's merge sort
    var c = try testCollection(&.{ 31, 12, 33, 14, 25, 16, 37, 28 });
    defer c.deinit();
    try c.sortBy(.{ .func = byTens });
    try expectWeights(&c, &.{ 16, 14, 12, 28, 25, 37, 33, 31 });
    var d = try testCollection(&.{ 31, 12, 33, 14, 25, 16, 37, 28 });
    defer d.deinit();
    try d.sortBy(.{ .func = byTens, .ascending = false });
    try expectWeights(&d, &.{ 37, 33, 31, 28, 25, 16, 14, 12 });
}

test "sort_empty_and_single" {
    var c = try testCollection(&.{});
    defer c.deinit();
    try c.sortBy(.{ .func = byWeight });
    try std.testing.expectEqual(@as(usize, 0), c.len());
    try c.push(testPath(4));
    try c.sortBy(.{ .func = byWeight });
    try expectWeights(&c, &.{4});
}

test "empty_collection" {
    var c: PathCollection = .init();
    defer c.deinit();
    try std.testing.expect(c.first() == null);
    try std.testing.expect(c.pop() == null);
    try std.testing.expectEqual(@as(usize, 0), c.len());
}

test "from_paths" {
    const paths = try gpa.alloc(Path, 3);
    for (paths, 0..) |*p, i| p.* = testPath(@intCast(i));
    var c = try PathCollection.fromPaths(paths);
    defer c.deinit();
    try expectWeights(&c, &.{ 0, 1, 2 });
}

test "carry_over" {
    var old = try testCollection(&.{ 1, 2 });
    defer old.deinit();
    var interfaces = [_][2]@import("../control_plane/path_metadata.zig").PathInterface{
        .{ .{ .id = 1, .ia = Ia.fromRaw(1) }, .{ .id = 2, .ia = Ia.fromRaw(2) } },
        .{ .{ .id = 3, .ia = Ia.fromRaw(1) }, .{ .id = 4, .ia = Ia.fromRaw(2) } },
    };
    old.items()[0].metadata = .{ .interfaces = &interfaces[0] };
    old.items()[1].metadata = .{ .interfaces = &interfaces[1] };
    old.items()[1].down_since = 77;

    var new = try testCollection(&.{ 8, 9, 10 });
    defer new.deinit();
    // new[0] is the same as old[1], new[1] is the same as old[0], new[2] is new
    new.items()[0].metadata = .{ .interfaces = &interfaces[1] };
    new.items()[1].metadata = .{ .interfaces = &interfaces[0] };
    new.items()[2].metadata = .{ .interfaces = interfaces[0][0..1] };

    const current = new.carryOver(&old, old.items()[1]);
    try std.testing.expectEqual(@as(?usize, 0), current);
    try std.testing.expectEqual(@as(u64, 77), new.items()[0].down_since);
    try std.testing.expectEqual(@as(u64, 0), new.items()[1].down_since);
    try std.testing.expectEqual(@as(u64, 0), new.items()[2].down_since);
    // The metadata is borrowed in this test: do not free it
    for (new.items()) |p| p.metadata = null;
    for (old.items()) |p| p.metadata = null;
}
