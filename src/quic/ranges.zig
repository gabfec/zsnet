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

//! A set of integers as sorted, disjoint ranges: the packet numbers that were received, the parts of the stream that
//! were received, acknowledged or lost.

const std = @import("std");
const sys = @import("../sys.zig");

const gpa = sys.allocator;

/// The integers from `start` up to, but not including, `end`.
pub const Range = struct { start: u64, end: u64 };

pub const RangeSet = struct {
    /// Sorted, disjoint and not adjacent.
    items: std.ArrayList(Range) = .empty,

    pub fn deinit(self: *RangeSet) void {
        self.items.deinit(gpa);
    }

    pub fn isEmpty(self: *const RangeSet) bool {
        return self.items.items.len == 0;
    }

    pub fn clear(self: *RangeSet) void {
        self.items.clearRetainingCapacity();
    }

    pub fn first(self: *const RangeSet) ?Range {
        return if (self.items.items.len > 0) self.items.items[0] else null;
    }

    pub fn last(self: *const RangeSet) ?Range {
        return if (self.items.items.len > 0) self.items.items[self.items.items.len - 1] else null;
    }

    pub fn contains(self: *const RangeSet, v: u64) bool {
        for (self.items.items) |r| {
            if (v < r.start) return false;
            if (v < r.end) return true;
        }
        return false;
    }

    /// Adds the range, merging it with the ranges it overlaps or touches.
    pub fn add(self: *RangeSet, start: u64, end: u64) error{OutOfMemory}!void {
        if (start >= end) return;
        var lo = start;
        var hi = end;
        // The first range that ends at or after `start` and the first one that starts after `end`
        var i: usize = 0;
        while (i < self.items.items.len and self.items.items[i].end < lo) i += 1;
        var j = i;
        while (j < self.items.items.len and self.items.items[j].start <= hi) : (j += 1) {
            lo = @min(lo, self.items.items[j].start);
            hi = @max(hi, self.items.items[j].end);
        }
        if (j - i == 1) {
            self.items.items[i] = .{ .start = lo, .end = hi };
        } else if (j == i) {
            try self.items.insert(gpa, i, .{ .start = lo, .end = hi });
        } else {
            self.items.items[i] = .{ .start = lo, .end = hi };
            self.items.replaceRangeAssumeCapacity(i + 1, j - i - 1, &.{});
        }
    }

    /// Removes the range.
    pub fn remove(self: *RangeSet, start: u64, end: u64) error{OutOfMemory}!void {
        if (start >= end) return;
        var i: usize = 0;
        while (i < self.items.items.len) {
            const r = self.items.items[i];
            if (r.end <= start) {
                i += 1;
                continue;
            }
            if (r.start >= end) break;
            if (r.start < start and r.end > end) {
                // Split
                self.items.items[i].end = start;
                try self.items.insert(gpa, i + 1, .{ .start = end, .end = r.end });
                return;
            }
            if (r.start < start) {
                self.items.items[i].end = start;
                i += 1;
            } else if (r.end > end) {
                self.items.items[i].start = end;
                i += 1;
            } else {
                _ = self.items.orderedRemove(i);
            }
        }
    }

    /// Keeps the `n` ranges with the largest numbers (for the ranges of an ACK frame).
    pub fn keepLast(self: *RangeSet, n: usize) void {
        const len = self.items.items.len;
        if (len <= n) return;
        self.items.replaceRangeAssumeCapacity(0, len - n, &.{});
    }
};

test "ranges: add, merge and remove" {
    var s: RangeSet = .{};
    defer s.deinit();
    try s.add(10, 20);
    try s.add(30, 40);
    try s.add(20, 30);
    try std.testing.expectEqual(@as(usize, 1), s.items.items.len);
    try std.testing.expectEqual(Range{ .start = 10, .end = 40 }, s.first().?);
    try s.add(0, 5);
    try s.add(50, 60);
    try s.add(4, 55);
    try std.testing.expectEqual(Range{ .start = 0, .end = 60 }, s.first().?);
    try s.remove(10, 20);
    try std.testing.expectEqual(@as(usize, 2), s.items.items.len);
    try std.testing.expect(!s.contains(15));
    try std.testing.expect(s.contains(25));
    try s.remove(0, 100);
    try std.testing.expect(s.isEmpty());
    try s.add(1, 2);
    try s.add(3, 4);
    try s.add(5, 6);
    s.keepLast(2);
    try std.testing.expectEqual(Range{ .start = 3, .end = 4 }, s.first().?);
}
