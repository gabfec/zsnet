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

//! Path segments (csnet: lib/common/path_segment.c).

const sys = @import("../sys.zig");
const AsEntry = @import("as_entry.zig").AsEntry;

/// The info of a segment.
pub const SegmentInfo = struct {
    /// The creation time as a Unix timestamp in seconds.
    timestamp: i64 = 0,
    segment_id: u16 = 0,
};

/// A path segment: the info of the segment and the entries of the ASes it passes, from the origin AS on.
pub const PathSegment = struct {
    info: SegmentInfo = .{},
    /// Allocated with `sys.allocator`.
    as_entries: []AsEntry = &.{},

    pub fn deinit(self: *PathSegment) void {
        for (self.as_entries) |*e| e.deinit();
        if (self.as_entries.len > 0) sys.allocator.free(self.as_entries);
        self.* = .{};
    }
};

/// Frees a slice of segments allocated with `sys.allocator` (and the segments).
pub fn freeSegments(segments: []PathSegment) void {
    for (segments) |*s| s.deinit();
    if (segments.len > 0) sys.allocator.free(segments);
}
