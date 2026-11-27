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

//! Helpers of the tests of the data plane: paths and collections built by hand (independent of the code that fetches
//! or combines paths) and SCMP errors.

const std = @import("std");
const sys = @import("../sys.zig");
const Ia = @import("../ia.zig").Ia;
const Path = @import("path.zig").Path;
const PathCollection = @import("../common/path_collection.zig").PathCollection;
const PathMetadata = @import("../control_plane/path_metadata.zig").PathMetadata;
const PathInterface = @import("../control_plane/path_metadata.zig").PathInterface;
const scmp = @import("scmp.zig");

const gpa = sys.allocator;

/// An interface of a path: the AS and the id of the interface in it.
pub const Hop = struct { ia: u64, id: u64 };

/// A SCION path from AS 1 to AS 3 that passes through the interfaces `hops` (with metadata, without a header).
pub fn makePath(hops: []const Hop) Path {
    var path = Path.init(Ia.fromRaw(1), Ia.fromRaw(3), .scion, &.{});
    const interfaces = gpa.alloc(PathInterface, hops.len) catch @panic("out of memory");
    for (hops, interfaces) |h, *i| i.* = .{ .id = h.id, .ia = Ia.fromRaw(h.ia) };
    path.metadata = .{ .interfaces = interfaces };
    return path;
}

/// A collection of paths, each moved into its own allocation. Free it with `freeCollection`.
pub fn makeCollection(comptime paths: []const []const Hop) PathCollection {
    var c: PathCollection = .{};
    inline for (paths) |hops| {
        const p = gpa.create(Path) catch @panic("out of memory");
        p.* = makePath(hops);
        c.paths.append(gpa, p) catch @panic("out of memory");
    }
    return c;
}

/// A collection with paths made by `makePath`; `ia`s etc. can be changed afterwards through `items()`.
pub fn freeCollection(c: *PathCollection) void {
    for (c.paths.items) |p| {
        p.deinit();
        gpa.destroy(p);
    }
    c.paths.deinit(gpa);
}

pub fn externalInterfaceDown(ia: u64, interface: u64) scmp.ScmpError {
    return .{
        .kind = .external_interface_down,
        .info = .{ .external_interface_down = .{ .ia = Ia.fromRaw(ia), .interface = interface } },
    };
}

pub fn internalConnectivityDown(ia: u64, ingress: u64, egress: u64) scmp.ScmpError {
    return .{
        .kind = .internal_connectivity_down,
        .info = .{ .internal_connectivity_down = .{
            .ia = Ia.fromRaw(ia),
            .ingress_interface = ingress,
            .egress_interface = egress,
        } },
    };
}
