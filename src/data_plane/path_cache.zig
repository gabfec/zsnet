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

//! The paths to the destinations that a socket sends to without being connected to them (csnet:
//! lib/data_plane/path_cache.c), so they are not fetched for every packet.

const std = @import("std");
const Ia = @import("../ia.zig").Ia;
const PathCollection = @import("../common/path_collection.zig").PathCollection;

pub const PATH_CACHE_SIZE = 8;

const Entry = struct {
    dst_ia: Ia = Ia.fromRaw(0),
    /// Null if the entry is not used.
    paths: ?PathCollection = null,
    last_used: u64 = 0,
};

/// When the cache is full, the least recently used destination is evicted. A default initialized cache is empty.
pub const PathCache = struct {
    entries: [PATH_CACHE_SIZE]Entry = @splat(.{}),
    clock: u64 = 0,

    fn findEntry(self: *PathCache, dst_ia: Ia) ?*Entry {
        for (&self.entries) |*entry| {
            if (entry.paths != null and entry.dst_ia == dst_ia) return entry;
        }
        return null;
    }

    // An unused entry, or the least recently used one if all are used.
    fn freeEntry(self: *PathCache) *Entry {
        var oldest = &self.entries[0];
        for (&self.entries) |*entry| {
            if (entry.paths == null) return entry;
            if (entry.last_used < oldest.last_used) oldest = entry;
        }
        return oldest;
    }

    /// The paths to a destination, null if they are not in the cache. They stay owned by the cache.
    pub fn get(self: *PathCache, dst_ia: Ia) ?*PathCollection {
        const entry = self.findEntry(dst_ia) orelse return null;
        self.clock += 1;
        entry.last_used = self.clock;
        return &entry.paths.?;
    }

    /// Adds the paths to a destination, which the cache then owns. They replace the paths that the destination had.
    pub fn put(self: *PathCache, dst_ia: Ia, paths: PathCollection) *PathCollection {
        const entry = self.findEntry(dst_ia) orelse self.freeEntry();
        if (entry.paths) |*old| old.deinit();
        self.clock += 1;
        entry.* = .{ .dst_ia = dst_ia, .paths = paths, .last_used = self.clock };
        return &entry.paths.?;
    }

    /// Frees all the paths of the cache, which is then empty.
    pub fn clear(self: *PathCache) void {
        for (&self.entries) |*entry| {
            if (entry.paths) |*p| p.deinit();
            entry.paths = null;
        }
    }
};

// ---------------------------------------------------------------------------------------------------------------
// Tests (csnet: test_path_cache.c)

const testing = std.testing;

test "path_cache_empty" {
    var cache: PathCache = .{};
    try testing.expect(cache.get(Ia.fromRaw(1)) == null);
}

test "path_cache_put_and_get" {
    var cache: PathCache = .{};
    defer cache.clear();
    const paths = cache.put(Ia.fromRaw(1), PathCollection.init());
    try testing.expectEqual(paths, cache.get(Ia.fromRaw(1)).?);
    try testing.expect(cache.get(Ia.fromRaw(2)) == null);
}

test "path_cache_put_replaces_the_paths" {
    var cache: PathCache = .{};
    defer cache.clear();
    var old = PathCollection.init();
    try old.push(@import("path.zig").Path.empty(Ia.fromRaw(1)));
    _ = cache.put(Ia.fromRaw(1), old);
    _ = cache.put(Ia.fromRaw(1), PathCollection.init());
    try testing.expectEqual(@as(usize, 0), cache.get(Ia.fromRaw(1)).?.len());
}

test "path_cache_evicts_the_least_recently_used" {
    // Fill the cache with the destinations 1 to PATH_CACHE_SIZE, in this order of use
    var cache: PathCache = .{};
    defer cache.clear();
    for (1..PATH_CACHE_SIZE + 1) |ia| _ = cache.put(Ia.fromRaw(ia), PathCollection.init());

    // Destination 1 is the least recently used. Getting it makes it the most recently used, so 2 becomes the least.
    try testing.expect(cache.get(Ia.fromRaw(1)) != null);

    // The cache is full, so adding one more destination evicts the least recently used one, 2
    _ = cache.put(Ia.fromRaw(PATH_CACHE_SIZE + 1), PathCollection.init());

    // Only destination 2 is gone, 1 is kept because it was used again
    try testing.expect(cache.get(Ia.fromRaw(1)) != null);
    try testing.expect(cache.get(Ia.fromRaw(2)) == null);
    for (3..PATH_CACHE_SIZE + 2) |ia| try testing.expect(cache.get(Ia.fromRaw(ia)) != null);
}

test "path_cache_clear" {
    var cache: PathCache = .{};
    _ = cache.put(Ia.fromRaw(1), PathCollection.init());
    cache.clear();
    try testing.expect(cache.get(Ia.fromRaw(1)) == null);
}
