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

//! AS entries of path segments (csnet: lib/common/as_entry.c). All slices and maps are owned by the entry and
//! allocated with `sys.allocator`; `deinit` frees them.

const std = @import("std");
const sys = @import("../sys.zig");
const Ia = @import("../ia.zig").Ia;
const HopField = @import("hop_field.zig").HopField;
const path_metadata = @import("../control_plane/path_metadata.zig");
const IfId = path_metadata.IfId;
const GeoCoordinates = path_metadata.GeoCoordinates;
const LinkType = path_metadata.LinkType;

const gpa = sys.allocator;

/// Interface ids to values.
pub fn IfMap(comptime V: type) type {
    return std.AutoHashMapUnmanaged(IfId, V);
}

/// Latencies in nanoseconds.
pub const LatencyInfo = struct {
    /// The latency between an interface and the other interfaces of the AS, keyed by interface id.
    intra: IfMap(u64) = .empty,
    /// The latency of the link of an interface to its neighbor, keyed by interface id.
    inter: IfMap(u64) = .empty,

    pub fn deinit(self: *LatencyInfo) void {
        self.intra.deinit(gpa);
        self.inter.deinit(gpa);
    }
};

/// Bandwidths in kbit/s.
pub const BandwidthInfo = struct {
    intra: IfMap(u64) = .empty,
    inter: IfMap(u64) = .empty,

    pub fn deinit(self: *BandwidthInfo) void {
        self.intra.deinit(gpa);
        self.inter.deinit(gpa);
    }
};

/// The static information extension of an AS entry.
pub const StaticInfoExtension = struct {
    latency: ?LatencyInfo = null,
    bandwidth: ?BandwidthInfo = null,
    geo: IfMap(GeoCoordinates) = .empty,
    link_type: IfMap(LinkType) = .empty,
    internal_hops: IfMap(u32) = .empty,
    note: ?[]u8 = null,

    pub fn deinit(self: *StaticInfoExtension) void {
        if (self.latency) |*l| l.deinit();
        if (self.bandwidth) |*b| b.deinit();
        var it = self.geo.valueIterator();
        while (it.next()) |g| g.deinit();
        self.geo.deinit(gpa);
        self.link_type.deinit(gpa);
        self.internal_hops.deinit(gpa);
        if (self.note) |n| gpa.free(n);
        self.* = .{};
    }
};

pub const PathSegmentExtensions = struct {
    static_info: ?StaticInfoExtension = null,

    pub fn deinit(self: *PathSegmentExtensions) void {
        if (self.static_info) |*s| s.deinit();
        self.* = .{};
    }
};

pub const HopEntry = struct {
    hop_field: HopField = .{},
    ingress_mtu: u16 = 0,
};

pub const PeerEntry = struct {
    hop_field: HopField = .{},
    peer: Ia = Ia.fromRaw(0),
    peer_interface: u16 = 0,
    peer_mtu: u16 = 0,
};

/// An AS entry of a path segment.
pub const AsEntry = struct {
    local: Ia = Ia.fromRaw(0),
    next: Ia = Ia.fromRaw(0),
    hop_entry: HopEntry = .{},
    /// Allocated with `sys.allocator`.
    peer_entries: []PeerEntry = &.{},
    mtu: u16 = 0,
    extensions: PathSegmentExtensions = .{},

    pub fn deinit(self: *AsEntry) void {
        if (self.peer_entries.len > 0) gpa.free(self.peer_entries);
        self.extensions.deinit();
        self.* = .{};
    }
};
