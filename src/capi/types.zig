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

//! The structs of the public C API that the library reads or writes, with the layout of the headers in
//! `include/scion/` (the test at the bottom compares sizes and offsets with the translated headers). The C names of
//! the callback fields are `fn` and `ctx`; `fn` is a keyword in Zig, so the field is called `func` (the layout is
//! what matters).
//!
//! Pointers to the handles (`struct scion_path *`, `scion_path_collection *`, ...) are pointers to the Zig types:
//! `*Path`, `*PathCollection`, `*Topology` (reference counted), `*Network`, `*Socket`.

const std = @import("std");
const sys = @import("../sys.zig");
const Path = @import("../data_plane/path.zig").Path;
const PathCollection = @import("../common/path_collection.zig").PathCollection;

/// `struct scion_policy`: `typedef void (*scion_policy_fn)(struct scion_path_collection *paths, void *ctx)`
pub const ScionPolicy = extern struct {
    func: ?*const fn (paths: *PathCollection, ctx: ?*anyopaque) callconv(.c) void,
    ctx: ?*anyopaque,
};

/// `struct scion_selector`: `struct scion_path *(*)(struct scion_path_collection *, const struct scion_path *current, void *ctx)`
pub const ScionSelector = extern struct {
    func: ?*const fn (paths: *PathCollection, current: ?*const Path, ctx: ?*anyopaque) callconv(.c) ?*Path,
    ctx: ?*anyopaque,
};

/// `struct scion_scmp_error_handler`: `void (*)(const struct scion_scmp_error *, void *ctx)`
pub const ScionScmpErrorHandler = extern struct {
    func: ?*const fn (err: *const ScionScmpError, ctx: ?*anyopaque) callconv(.c) void,
    ctx: ?*anyopaque,
};

/// `struct scion_path_predicate`: `bool (*)(struct scion_path *path, void *ctx)`
pub const ScionPathPredicate = extern struct {
    func: ?*const fn (path: *Path, ctx: ?*anyopaque) callconv(.c) bool,
    ctx: ?*anyopaque,
};

/// `struct scion_path_comparator`: `int (*)(struct scion_path *, struct scion_path *, void *ctx)`
pub const ScionPathComparator = extern struct {
    func: ?*const fn (a: *Path, b: *Path, ctx: ?*anyopaque) callconv(.c) c_int,
    ctx: ?*anyopaque,
    ascending: bool,
};

pub const ScionPathInterface = extern struct {
    id: u64,
    ia: u64,
};

pub const ScionGeoCoordinates = extern struct {
    latitude: f32,
    longitude: f32,
    address: ?[*:0]u8,
};

/// `struct scion_path_metadata`; what the pointers point to and their lengths are documented in the header.
pub const ScionPathMetadata = extern struct {
    ases: ?[*]u64,
    ases_len: usize,
    interfaces: ?[*]ScionPathInterface,
    interfaces_len: usize,
    mtu: u32,
    expiry: i64,
    latencies: ?[*]sys.timeval,
    bandwidths: ?[*]u64,
    geo: ?[*]ScionGeoCoordinates,
    /// `enum scion_link_type`
    link_types: ?[*]u32,
    internal_hops: ?[*]u32,
    notes: ?[*]?[*:0]u8,
};

/// `struct scion_scmp_error`
pub const ScionScmpError = extern struct {
    /// `enum scion_scmp_type`
    type: u32,
    code: u8,
    info: extern union {
        packet_too_big: extern struct { mtu: u16 },
        parameter_problem: extern struct { pointer: u16 },
        external_interface_down: extern struct { ia: u64, interface: u64 },
        internal_connectivity_down: extern struct { ia: u64, ingress_interface: u64, egress_interface: u64 },
    },
    packet: ?[*]const u8,
    packet_length: u16,
};

/// `struct scion_scmp_echo`
pub const ScionScmpEcho = extern struct {
    type: u32,
    id: u16,
    seqno: u16,
    data: ?[*]const u8,
    data_length: u16,
};

/// `struct scion_scmp_traceroute`
pub const ScionScmpTraceroute = extern struct {
    type: u32,
    id: u16,
    seqno: u16,
    ia: u64,
    interface: u64,
};

/// `struct scion_timestamp`
pub const ScionTimestamp = extern struct {
    /// `enum scion_timestamp_level`
    level: u32,
    time: sys.timespec,
};

test "layout of the structs of the C API" {
    const c = @import("c_headers");
    inline for (.{
        .{ ScionPolicy, c.struct_scion_policy },
        .{ ScionSelector, c.struct_scion_selector },
        .{ ScionScmpErrorHandler, c.struct_scion_scmp_error_handler },
        .{ ScionPathPredicate, c.struct_scion_path_predicate },
        .{ ScionPathComparator, c.struct_scion_path_comparator },
        .{ ScionPathInterface, c.struct_scion_path_interface },
        .{ ScionGeoCoordinates, c.struct_scion_geo_coordinates },
        .{ ScionPathMetadata, c.struct_scion_path_metadata },
        .{ ScionScmpError, c.struct_scion_scmp_error },
        .{ ScionScmpEcho, c.struct_scion_scmp_echo },
        .{ ScionScmpTraceroute, c.struct_scion_scmp_traceroute },
        .{ ScionTimestamp, c.struct_scion_timestamp },
    }) |pair| {
        const Z = pair[0];
        const C = pair[1];
        try std.testing.expectEqual(@sizeOf(C), @sizeOf(Z));
        try std.testing.expectEqual(@alignOf(C), @alignOf(Z));
        // The fields have the same order and offsets (the C fields are named like ours, except `fn` -> `func`).
        inline for (comptime std.meta.fieldNames(Z), comptime std.meta.fieldNames(C)) |zf, cf| {
            try std.testing.expectEqual(@offsetOf(C, cf), @offsetOf(Z, zf));
        }
    }
}
