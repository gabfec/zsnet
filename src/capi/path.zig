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

//! C API: paths and path collections. Owner: PATHS.
//!
//! Exports (include/scion/scion_path.h): scion_path_reverse, scion_path_get_numhops, scion_path_is_down,
//! scion_path_set_router_alert, scion_path_free, scion_path_get_metadata, scion_path_print, scion_path_print_metadata,
//! scion_path_collection_free, scion_path_collection_find, scion_path_collection_pop, scion_path_collection_first,
//! scion_path_collection_sort, scion_path_collection_filter, scion_path_collection_size,
//! scion_path_collection_as_array, scion_path_collection_print, scion_path_collection_fetch
//!
//! `struct scion_path *` is a `*Path` (the pointer of a path in a `PathCollection` is the handle; `scion_path_pop`ed
//! paths and the ones of `scion_recvfrom` are freed with `scion_path_free` = `Path.deinit` + `gpa.destroy`).
//! `scion_path_get_metadata` builds the C layout (`types.ScionPathMetadata`, all memory in one allocation made with
//! `sys.cMalloc`) once and keeps it in `Path.capi_cache` (+ `capi_cache_free`), so that the pointer stays valid.
//! `scion_path_collection_as_array` returns a malloc'd array of the handles that the caller frees.

const std = @import("std");
const sys = @import("../sys.zig");
const types = @import("types.zig");
const error_mod = @import("../error.zig");
const Ia = @import("../ia.zig").Ia;
const Path = @import("../data_plane/path.zig").Path;
const PathCollection = @import("../common/path_collection.zig").PathCollection;
const Network = @import("../control_plane/network.zig").Network;
const path_fetch = @import("../control_plane/path_fetch.zig");
const path_metadata = @import("../control_plane/path_metadata.zig");
const PathMetadata = path_metadata.PathMetadata;

const gpa = sys.allocator;

// ---------------------------------------------------------------------------------------------------------------
// The C layout of the metadata

/// Reserves `n` elements of `T` after `total` bytes and returns their offset.
fn reserve(total: *usize, comptime T: type, n: usize) usize {
    const offset = std.mem.alignForward(usize, total.*, @alignOf(T));
    total.* = offset + n * @sizeOf(T);
    return offset;
}

/// The length of a text without its NUL bytes: a C string cannot hold them.
fn cleanLen(s: []const u8) usize {
    var n: usize = 0;
    for (s) |c| n += @intFromBool(c != 0);
    return n;
}

/// Copies a text without its NUL bytes and terminates it. Returns the string.
fn putString(block: [*]u8, offset: *usize, s: []const u8) [*:0]u8 {
    const start = offset.*;
    var at = start;
    for (s) |c| {
        if (c == 0) continue;
        block[at] = c;
        at += 1;
    }
    block[at] = 0;
    offset.* = at + 1;
    return @ptrCast(block + start);
}

fn arrayPtr(comptime T: type, block: [*]u8, offset: usize, n: usize) ?[*]T {
    if (n == 0) return null;
    return @ptrCast(@alignCast(block + offset));
}

/// Builds the C view of the metadata in ONE block made with `sys.cMalloc`: the struct first, then the arrays and the
/// strings. The pointers of the struct point into the block. Null if memory is short.
fn buildCMetadata(meta: *const PathMetadata) ?*types.ScionPathMetadata {
    var total: usize = 0;
    const head_off = reserve(&total, types.ScionPathMetadata, 1);
    const ases_off = reserve(&total, u64, meta.ases.len);
    const ifs_off = reserve(&total, types.ScionPathInterface, meta.interfaces.len);
    const lat_off = reserve(&total, sys.timeval, meta.latencies.len);
    const bw_off = reserve(&total, u64, meta.bandwidths.len);
    const geo_off = reserve(&total, types.ScionGeoCoordinates, meta.geo.len);
    const lt_off = reserve(&total, u32, meta.link_types.len);
    const ih_off = reserve(&total, u32, meta.internal_hops.len);
    const notes_off = reserve(&total, ?[*:0]u8, meta.notes.len);
    var strings_off = total;
    for (meta.geo) |g| {
        if (g) |gg| if (gg.address) |a| {
            total += cleanLen(a) + 1;
        };
    }
    for (meta.notes) |n| total += cleanLen(n) + 1;

    const raw = sys.cMalloc(total) orelse return null;
    const block: [*]u8 = @ptrCast(raw);

    const head: *types.ScionPathMetadata = @ptrCast(@alignCast(block + head_off));
    head.* = .{
        .ases = arrayPtr(u64, block, ases_off, meta.ases.len),
        .ases_len = meta.ases.len,
        .interfaces = arrayPtr(types.ScionPathInterface, block, ifs_off, meta.interfaces.len),
        .interfaces_len = meta.interfaces.len,
        .mtu = meta.mtu,
        .expiry = meta.expiry,
        .latencies = arrayPtr(sys.timeval, block, lat_off, meta.latencies.len),
        .bandwidths = arrayPtr(u64, block, bw_off, meta.bandwidths.len),
        .geo = arrayPtr(types.ScionGeoCoordinates, block, geo_off, meta.geo.len),
        .link_types = arrayPtr(u32, block, lt_off, meta.link_types.len),
        .internal_hops = arrayPtr(u32, block, ih_off, meta.internal_hops.len),
        .notes = arrayPtr(?[*:0]u8, block, notes_off, meta.notes.len),
    };

    if (head.ases) |p| for (meta.ases, p[0..meta.ases.len]) |ia, *o| {
        o.* = ia.raw();
    };
    if (head.interfaces) |p| for (meta.interfaces, p[0..meta.interfaces.len]) |i, *o| {
        o.* = .{ .id = i.id, .ia = i.ia.raw() };
    };
    // An unset latency is 0 s and -1 us.
    if (head.latencies) |p| for (meta.latencies, p[0..meta.latencies.len]) |l, *o| {
        if (l) |ns| {
            o.* = .{ .sec = @intCast(ns / std.time.ns_per_s), .usec = @intCast(ns % std.time.ns_per_s / std.time.ns_per_us) };
        } else {
            o.* = .{ .sec = 0, .usec = -1 };
        }
    };
    if (head.bandwidths) |p| for (meta.bandwidths, p[0..meta.bandwidths.len]) |b, *o| {
        o.* = b orelse 0;
    };
    if (head.geo) |p| for (meta.geo, p[0..meta.geo.len]) |g, *o| {
        if (g) |gg| {
            const address: ?[*:0]u8 = if (gg.address) |a| putString(block, &strings_off, a) else null;
            o.* = .{ .latitude = gg.latitude, .longitude = gg.longitude, .address = address };
        } else {
            o.* = .{ .latitude = std.math.nan(f32), .longitude = std.math.nan(f32), .address = null };
        }
    };
    if (head.link_types) |p| for (meta.link_types, p[0..meta.link_types.len]) |l, *o| {
        o.* = @intFromEnum(l);
    };
    if (head.internal_hops) |p| for (meta.internal_hops, p[0..meta.internal_hops.len]) |h, *o| {
        o.* = h orelse 0;
    };
    if (head.notes) |p| for (meta.notes, p[0..meta.notes.len]) |n, *o| {
        o.* = putString(block, &strings_off, n);
    };
    return head;
}

fn freeCache(cache: *anyopaque) void {
    sys.cFree(cache);
}

// ---------------------------------------------------------------------------------------------------------------
// SCION path

/// Reverses a path.
/// Creates an empty path in which a socket can store the path that a packet was received on; its buffer fits the
/// longest SCION path, so receiving does not allocate memory.
pub export fn scion_path_create(path: *?*Path) callconv(.c) c_int {
    const p = gpa.create(Path) catch return error_mod.code(error.OutOfMemory);
    p.* = Path.initReceiving(Ia.fromRaw(0)) catch |e| {
        gpa.destroy(p);
        return error_mod.code(e);
    };
    path.* = p;
    return 0;
}

pub export fn scion_path_reverse(path: *Path) callconv(.c) c_int {
    return error_mod.toCode(path.reverse());
}

/// Gets the number of hops of a path.
pub export fn scion_path_get_numhops(path: *const Path) callconv(.c) usize {
    return path.numHops();
}

/// Checks if a path is down.
pub export fn scion_path_is_down(path: *const Path) callconv(.c) bool {
    return path.isDown();
}

/// Makes the border router of one interface of a path process the SCMP message sent along the path.
pub export fn scion_path_set_router_alert(path: *Path, interface_index: usize) callconv(.c) c_int {
    return error_mod.toCode(path.setRouterAlert(interface_index));
}

/// Frees a path.
pub export fn scion_path_free(path: ?*Path) callconv(.c) void {
    const p = path orelse return;
    p.deinit();
    gpa.destroy(p);
}

/// Gets the metadata of a path. The metadata is owned by the path. NULL if the path has no metadata.
pub export fn scion_path_get_metadata(path: *const Path) callconv(.c) ?*const types.ScionPathMetadata {
    const meta = &(path.metadata orelse return null);
    // The cache is part of the path, not of its (immutable) contents
    const mutable: *Path = @constCast(path);
    if (mutable.capi_cache) |cache| return @ptrCast(@alignCast(cache));
    const built = buildCMetadata(meta) orelse return null;
    mutable.capi_cache = built;
    mutable.capi_cache_free = freeCache;
    return built;
}

fn writeInterfaces(w: *std.Io.Writer, meta: *const PathMetadata) std.Io.Writer.Error!void {
    const interfaces = meta.interfaces;
    if (interfaces.len == 0) return;
    // Print first AS
    try w.print("{f} {d}>", .{ interfaces[0].ia, interfaces[0].id });
    // Print Intermediate ASes
    for (0..(interfaces.len -| 2) / 2) |i| {
        const in_intf = interfaces[i * 2 + 1];
        const out_intf = interfaces[i * 2 + 2];
        try w.print("{d} {f} {d}>", .{ in_intf.id, in_intf.ia, out_intf.id });
    }
    // Print last AS
    const last = interfaces[interfaces.len - 1];
    try w.print("{d} {f}", .{ last.id, last.ia });
}

/// The text `scion_path_print` prints: nothing for a SCION path without metadata (a path of a received packet).
pub fn writePath(w: *std.Io.Writer, path: *const Path) std.Io.Writer.Error!void {
    switch (path.path_type) {
        .empty => try w.writeAll("Hops: Empty Path\n"),
        .scion => if (path.metadata) |*meta| {
            try w.writeAll("Hops: [");
            try writeInterfaces(w, meta);
            try w.print("] MTU: {d}\n", .{meta.mtu});
        },
        _ => {},
    }
}

/// Prints a path to stdout.
pub export fn scion_path_print(path: ?*const Path) callconv(.c) void {
    const p = path orelse return;
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    writePath(&aw.writer, p) catch return;
    path_metadata.printText(aw.written());
}

/// Prints the metadata of a path to stdout.
pub export fn scion_path_print_metadata(path: *const Path) callconv(.c) void {
    if (path.metadata) |*meta| {
        meta.print();
    } else {
        path_metadata.printText("No metadata available\n");
    }
}

// ---------------------------------------------------------------------------------------------------------------
// SCION path collection

/// Frees a path collection and all the paths in it.
pub export fn scion_path_collection_free(paths: ?*PathCollection) callconv(.c) void {
    const c = paths orelse return;
    c.deinit();
    gpa.destroy(c);
}

/// A C predicate or comparator with its context. The collection calls it through a function that finds this struct
/// through its context pointer, which lives on the stack of the call.
const CPredicate = struct {
    predicate: types.ScionPathPredicate,

    fn call(ctx: ?*anyopaque, path: *Path) bool {
        const self: *const CPredicate = @ptrCast(@alignCast(ctx.?));
        return self.predicate.func.?(path, self.predicate.ctx);
    }
};

const CComparator = struct {
    comparator: types.ScionPathComparator,

    fn call(ctx: ?*anyopaque, a: *Path, b: *Path) i32 {
        const self: *const CComparator = @ptrCast(@alignCast(ctx.?));
        return self.comparator.func.?(a, b, self.comparator.ctx);
    }
};

/// Finds the first path of a collection for which the predicate is true. NULL if there is none.
pub export fn scion_path_collection_find(paths: *PathCollection, predicate: types.ScionPathPredicate) callconv(.c) ?*Path {
    if (predicate.func == null) return null;
    var c: CPredicate = .{ .predicate = predicate };
    return paths.find(.{ .ctx = &c, .func = CPredicate.call });
}

/// Gets and removes the first path of a collection. The path must be freed by the caller.
pub export fn scion_path_collection_pop(paths: *PathCollection) callconv(.c) ?*Path {
    return paths.remove(0);
}

/// Gets the first path of a collection without removing it. NULL if the collection is empty.
pub export fn scion_path_collection_first(paths: *PathCollection) callconv(.c) ?*Path {
    return paths.first();
}

/// Sorts a collection.
pub export fn scion_path_collection_sort(paths: *PathCollection, comparator: types.ScionPathComparator) callconv(.c) void {
    if (comparator.func == null) return;
    var c: CComparator = .{ .comparator = comparator };
    // Running out of memory leaves the order as it was; there is no way to report it
    paths.sortBy(.{ .ctx = &c, .func = CComparator.call, .ascending = comparator.ascending }) catch {};
}

/// Removes the paths for which the predicate is false from a collection and frees them.
pub export fn scion_path_collection_filter(paths: *PathCollection, predicate: types.ScionPathPredicate) callconv(.c) void {
    if (predicate.func == null) return;
    var c: CPredicate = .{ .predicate = predicate };
    paths.retain(.{ .ctx = &c, .func = CPredicate.call });
}

/// Gets the number of paths in a collection.
pub export fn scion_path_collection_size(paths: *const PathCollection) callconv(.c) usize {
    return paths.len();
}

/// Creates an array of the paths of a collection. The array must be freed (with `free`) by the caller, the paths
/// must not be. The array is never NULL, unless memory is short.
pub export fn scion_path_collection_as_array(paths: *PathCollection, len: *usize) callconv(.c) ?[*]*Path {
    const items = paths.items();
    // At least one element, so that the result is never NULL for an empty collection
    const raw = sys.cMalloc(@max(items.len, 1) * @sizeOf(*Path)) orelse {
        len.* = 0;
        return null;
    };
    const array: [*]*Path = @ptrCast(@alignCast(raw));
    @memcpy(array[0..items.len], items);
    len.* = items.len;
    return array;
}

pub fn writeCollection(w: *std.Io.Writer, paths: *const PathCollection) std.Io.Writer.Error!void {
    if (paths.len() == 0) return;
    try w.writeAll("Available paths:\n");
    var length: usize = 0;
    for (paths.items(), 0..) |path, i| {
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
        try w.print("[{d}]:  ", .{i});
        try writePath(w, path);
    }
}

/// Prints a path collection to stdout.
pub export fn scion_path_collection_print(paths: ?*const PathCollection) callconv(.c) void {
    const c = paths orelse return;
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    writeCollection(&aw.writer, c) catch return;
    path_metadata.printText(aw.written());
}

/// Fetches the paths from the local SCION network to the destination IA.
pub export fn scion_path_collection_fetch(
    network: *const Network,
    dst: u64,
    opt: c_uint,
    paths: *?*PathCollection,
) callconv(.c) c_int {
    var collection = path_fetch.fetch(network, Ia.fromRaw(dst), opt) catch |err| return error_mod.code(err);
    const handle = gpa.create(PathCollection) catch {
        collection.deinit();
        return error_mod.code(error.OutOfMemory);
    };
    handle.* = collection;
    paths.* = handle;
    return 0;
}

test {
    _ = @import("path_tests.zig");
}
