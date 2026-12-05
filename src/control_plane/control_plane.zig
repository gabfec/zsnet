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

//! The requests that a network makes to the control plane of its local AS (csnet: lib/control_plane/control_plane.h),
//! which the topology of the network makes with an API of the control plane. Each API implements them in its own
//! directory, and only the function that creates a topology with an API refers to its implementation, so that a
//! program contains only the APIs that it uses.

const Error = @import("../error.zig").Error;
const Ia = @import("../ia.zig").Ia;
const Network = @import("network.zig").Network;
const Topology = @import("topology.zig").Topology;
const PathSegment = @import("../common/path_segment.zig").PathSegment;
const freeSegments = @import("../common/path_segment.zig").freeSegments;
const CertChain = @import("pki/cert_chain.zig").CertChain;
const Trc = @import("pki/trc.zig").Trc;

/// The up, core and down segments that the paths from a source AS to a destination AS are built from. A list is empty
/// if the paths need no segments of its type. The lists are allocated with `sys.allocator`.
pub const Segments = struct {
    ups: []PathSegment = &.{},
    cores: []PathSegment = &.{},
    downs: []PathSegment = &.{},

    pub fn deinit(self: *Segments) void {
        freeSegments(self.ups);
        freeSegments(self.cores);
        freeSegments(self.downs);
        self.* = .{};
    }
};

/// An API of the control plane: the functions that a topology makes the requests of its networks with.
pub const ControlPlane = struct {
    /// See `fetchSegments`.
    fetch_segments: *const fn (net: *const Network, src: Ia, dst: Ia) Error!Segments,
    /// See `fetchChain`.
    fetch_chain: *const fn (net: *const Network, ia: Ia, subject_key_id: []const u8, now: i64) Error!CertChain,
    /// See `fetchTrc`.
    fetch_trc: *const fn (net: *const Network, isd: u16, base: u64, serial: u64) Error!Trc,
    /// Frees what the API keeps in a topology, null if nothing.
    free_topology: ?*const fn (topology: *Topology) void = null,
};

/// Fetches the up, core and down path segments that the paths from a source AS to another destination AS are built
/// from. Free them with `Segments.deinit`.
pub fn fetchSegments(net: *const Network, src: Ia, dst: Ia) Error!Segments {
    return net.topology.control_plane.fetch_segments(net, src, dst);
}

/// Fetches the certificate chains of an AS with a subject key ID, and returns the first one that the network verifies
/// at a time, see `network_trcs.verifyRequestedChain`. `error.CertChainUnverified` if none of them can be verified.
pub fn fetchChain(net: *const Network, ia: Ia, subject_key_id: []const u8, now: i64) Error!CertChain {
    return net.topology.control_plane.fetch_chain(net, ia, subject_key_id, now);
}

/// Fetches a TRC of an ISD with a base and a serial number. `error.TrcInvalid` if the control plane does not have it.
pub fn fetchTrc(net: *const Network, isd: u16, base: u64, serial: u64) Error!Trc {
    return net.topology.control_plane.fetch_trc(net, isd, base, serial);
}
