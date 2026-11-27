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

//! The network context (csnet: lib/control_plane/network.c): what a socket needs to talk to the SCION network.

const Error = @import("../error.zig").Error;
const Topology = @import("topology.zig").Topology;
const AddrFamily = @import("../addr.zig").AddrFamily;
const network_trcs = @import("network_trcs.zig");
const TrcStore = network_trcs.TrcStore;

/// A network. The C handle `struct scion_network *` is a `*Network` allocated with `sys.allocator`.
pub const Network = struct {
    /// A reference (`Topology.retain`) that `deinit` releases.
    topology: *Topology,
    /// The TRCs of the network (`network_trcs.zig`), shared with the copies of the network that the sockets keep;
    /// a reference that `deinit` releases. `scion_network` creates it; a network without one has no TRCs.
    trcs: ?*TrcStore = null,

    /// Retains the topology.
    pub fn init(topology: *Topology) Network {
        return .{ .topology = topology.retain() };
    }

    /// A copy that shares the topology and the TRCs.
    pub fn clone(self: *const Network) Network {
        return .{ .topology = self.topology.retain(), .trcs = if (self.trcs) |t| t.retain() else null };
    }

    pub fn deinit(self: *Network) void {
        if (self.trcs) |t| t.release();
        self.topology.release();
    }

    /// Loads the TRCs of a directory (its .trc files, PEM or DER, see `network_trcs.loadTrcs`), with which the network
    /// verifies the paths it fetches and leaves out those that cannot be verified (`scion_network_load_trcs`). Load
    /// them before the sockets are created: a socket keeps a copy of the network (`clone`).
    pub fn loadTrcs(self: *Network, dir_path: []const u8) Error!void {
        if (self.trcs == null) self.trcs = try TrcStore.create();
        return network_trcs.loadTrcs(self.trcs.?, dir_path);
    }

    /// The local address family of the network (the one of the control service address).
    pub fn localAddrFamily(self: *const Network) AddrFamily {
        return self.topology.local_addr_family;
    }
};

test "Network.loadTrcs creates the store of the TRCs" {
    const testing = @import("std").testing;
    const topology = try Topology.fromFile("minimal.json");
    defer topology.release();
    var network = Network.init(topology);
    defer network.deinit();
    try testing.expect(!network_trcs.hasTrcs(&network));
    try testing.expectError(error.FileNotFound, network.loadTrcs("missing"));
    try network.loadTrcs("trcs");
    try testing.expect(network_trcs.hasTrcs(&network));
    // A copy, as a socket keeps it, shares the TRCs
    var copy = network.clone();
    defer copy.deinit();
    try testing.expect(network_trcs.hasTrcs(&copy));
}
