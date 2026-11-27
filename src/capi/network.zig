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

//! C API: the network. Owner: NET.
//!
//! Exports (include/scion/scion.h): scion_network, scion_network_free, scion_network_load_trcs,
//! scion_network_get_local_addr_family
//!
//! `struct scion_network *` is a `*Network` allocated with `sys.allocator`; `scion_network` retains the topology and
//! creates the store of the TRCs, which the sockets of the network share.

const std = @import("std");
const sys = @import("../sys.zig");
const err = @import("../error.zig");
const Topology = @import("../control_plane/topology.zig").Topology;
const Network = @import("../control_plane/network.zig").Network;
const network_trcs = @import("../control_plane/network_trcs.zig");

const gpa = sys.allocator;

/// Initializes a network with a topology: the network keeps a reference to the topology.
pub export fn scion_network(net: **Network, topology: *const Topology) callconv(.c) c_int {
    const n = gpa.create(Network) catch return err.code(error.OutOfMemory);
    const trcs = network_trcs.TrcStore.create() catch {
        gpa.destroy(n);
        return err.code(error.OutOfMemory);
    };
    n.* = Network.init(@constCast(topology));
    n.trcs = trcs;
    net.* = n;
    return 0;
}

/// Loads the TRCs of a directory (its .trc files, PEM or DER) into a network, see `network_trcs.loadTrcs`.
pub export fn scion_network_load_trcs(net: *Network, dir: [*:0]const u8) callconv(.c) c_int {
    if (net.trcs == null) net.trcs = network_trcs.TrcStore.create() catch return err.code(error.OutOfMemory);
    return err.toCode(network_trcs.loadTrcs(net.trcs.?, std.mem.span(dir)));
}

/// Frees a network.
pub export fn scion_network_free(net: ?*Network) callconv(.c) void {
    if (net) |n| {
        n.deinit();
        gpa.destroy(n);
    }
}

/// Gets the local address family of a network (`enum scion_addr_family`).
pub export fn scion_network_get_local_addr_family(net: *const Network) callconv(.c) c_int {
    return net.localAddrFamily().toRaw();
}

const testing = std.testing;
const topology_api = @import("topology.zig");

test "scion_network" {
    var topo: *Topology = undefined;
    try testing.expectEqual(@as(c_int, 0), topology_api.scion_topology_from_file(&topo, "ipv6.json"));
    var net: *Network = undefined;
    try testing.expectEqual(@as(c_int, 0), scion_network(&net, topo));
    // the network keeps the topology alive
    topology_api.scion_topology_free(topo);
    try testing.expectEqual(@as(c_int, sys.AF_INET6), scion_network_get_local_addr_family(net));
    scion_network_free(net);
    scion_network_free(null);
}

test "scion_network_load_trcs" {
    var topo: *Topology = undefined;
    try testing.expectEqual(@as(c_int, 0), topology_api.scion_topology_from_file(&topo, "minimal.json"));
    defer topology_api.scion_topology_free(topo);
    var net: *Network = undefined;
    try testing.expectEqual(@as(c_int, 0), scion_network(&net, topo));
    defer scion_network_free(net);
    try testing.expect(!network_trcs.hasTrcs(net));
    try testing.expectEqual(err.code(error.FileNotFound), scion_network_load_trcs(net, "missing"));
    try testing.expectEqual(@as(c_int, 0), scion_network_load_trcs(net, "trcs"));
    try testing.expect(network_trcs.hasTrcs(net));
    // A copy, as a socket keeps it, shares the TRCs
    var copy = net.clone();
    defer copy.deinit();
    try testing.expect(network_trcs.hasTrcs(&copy));
}

test "scion_network: IPv4" {
    var topo: *Topology = undefined;
    try testing.expectEqual(@as(c_int, 0), topology_api.scion_topology_from_file(&topo, "minimal.json"));
    defer topology_api.scion_topology_free(topo);
    var net: *Network = undefined;
    try testing.expectEqual(@as(c_int, 0), scion_network(&net, topo));
    defer scion_network_free(net);
    try testing.expectEqual(@as(c_int, sys.AF_INET), scion_network_get_local_addr_family(net));
    try testing.expectEqual(@as(usize, 2), topo.refs);
}
