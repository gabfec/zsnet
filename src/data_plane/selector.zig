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

//! Path selectors (csnet: lib/data_plane/selector.c): they choose which allowed path a connected socket uses.

const PathCollection = @import("../common/path_collection.zig").PathCollection;
const Path = @import("path.zig").Path;

/// A path selector. `func` returns the path to use (a pointer into `paths`, null for none); `current` is the path
/// used before, if it is still in the collection. Like for the policies, `capi/selector.zig` wraps C selectors.
pub const PathSelector = struct {
    ctx: ?*anyopaque = null,
    func: *const fn (ctx: ?*anyopaque, paths: *PathCollection, current: ?*const Path) ?*Path,

    pub fn select(self: PathSelector, paths: *PathCollection, current: ?*const Path) ?*Path {
        return self.func(self.ctx, paths, current);
    }
};

/// The default selector (`scion_selector_default`): the current path while it is not down, otherwise the first path
/// that is not down, otherwise the path that was marked down first.
pub const default_selector: PathSelector = .{ .func = defaultSelect };

fn defaultSelect(_: ?*anyopaque, paths: *PathCollection, current: ?*const Path) ?*Path {
    var first_up: ?*Path = null;
    var first_down: ?*Path = null;
    for (paths.items()) |path| {
        if (!path.isDown()) {
            if (current != null and current.? == path) return path;
            if (first_up == null) first_up = path;
        } else if (first_down == null or path.down_since < first_down.?.down_since) {
            first_down = path;
        }
    }
    return first_up orelse first_down;
}

test {
    _ = @import("selector_tests.zig");
}
