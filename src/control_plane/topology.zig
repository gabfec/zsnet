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

//! The local topology: how to reach the SCION infrastructure of the local AS (csnet: lib/control_plane/topology.c).
//! The function that creates a topology chooses the API of the control plane that its networks use: `fromFile` the
//! control service (`control_service/topology_file.zig`), `fromEndhostApi` the endhost API
//! (`endhost/topology_api.zig`).

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const Ia = @import("../ia.zig").Ia;
const AddrFamily = @import("../addr.zig").AddrFamily;
const SocketAddr = @import("../addr.zig").SocketAddr;
const IfId = @import("path_metadata.zig").IfId;
const ControlPlane = @import("control_plane.zig").ControlPlane;
const topology_file = @import("control_service/topology_file.zig");
const topology_api = @import("endhost/topology_api.zig");
const connectrpc = @import("endhost/connectrpc.zig");

const gpa = sys.allocator;
/// Matches any interface when determining the next underlay hop.
pub const INTERFACE_ANY: IfId = 0;

pub const BorderRouter = struct {
    /// The ids of the interfaces of the border router, allocated with `sys.allocator`.
    ifids: []IfId,
    /// The underlay address of the border router.
    addr: SocketAddr,
};

/// A topology. Shared by reference counting: the C handle `struct scion_topology *` is a `*Topology`, and every
/// `Network` holds a reference, so that the topology may be freed (`scion_topology_free` = `release`) before the
/// networks that use it.
pub const Topology = struct {
    ia: Ia,
    local_core: bool,
    /// The address of the control service, if it is the API of the control plane.
    cs_addr: SocketAddr,
    /// The server of the endhost API, if it is the API of the control plane.
    endhost_api: ?connectrpc.Server = null,
    local_addr_family: AddrFamily,
    /// Allocated with `sys.allocator`.
    border_routers: []BorderRouter,
    /// The API of the control plane of the local AS.
    control_plane: *const ControlPlane,
    refs: usize = 1,

    /// Loads a topology file (`topology.json`) with the validation and the error codes of csnet
    /// (`error.FileNotFound`, `error.TopologyInvalid`); its networks use the control service of the local AS. Returns a
    /// topology with one reference.
    pub fn fromFile(path: []const u8) Error!*Topology {
        return topology_file.fromFile(path);
    }

    /// Parses the JSON of a topology file, see `fromFile`. Returns a topology with one reference.
    pub fn fromJson(text: []const u8) Error!*Topology {
        return topology_file.fromJson(text);
    }

    /// Creates a topology with the endhost API of the local AS
    /// (https://docs.scion.org/en/latest/dev/design/endhost-api.html), which tells the topology the routers of the AS,
    /// and whose networks use it as the API of the control plane. `url` is `http://<host>[:<port>][/<prefix>]`, where
    /// the host is an IPv4 address, an IPv6 address in brackets or a name, or `unix:<path>` for a Unix socket (not on
    /// the ESP32). `ia` is the local AS, or null if the endhost API serves only one AS. `error.NotSupported` for an
    /// https URL, `error.AddrInvalid` for another invalid URL, `error.ControlServiceConnectFail` if the name of the host
    /// has no address, cannot be looked up (for example without a DNS server), or the endhost API cannot be reached,
    /// `error.TopologyInvalid` if the endhost API does not serve the AS, or serves several ASes and `ia` is null. The library does not use TLS: reach the endhost API over a
    /// trusted network or a Unix socket. Returns a topology with one reference.
    pub fn fromEndhostApi(url: []const u8, ia: ?Ia) Error!*Topology {
        return topology_api.fromEndhostApi(url, ia);
    }

    /// Adds a reference and returns the topology.
    pub fn retain(self: *Topology) *Topology {
        self.refs += 1;
        return self;
    }

    /// Drops a reference, frees the topology with the last one.
    pub fn release(self: *Topology) void {
        self.refs -= 1;
        if (self.refs > 0) return;
        if (self.control_plane.free_topology) |free| free(self);
        freeBorderRouters(self.border_routers);
        gpa.destroy(self);
    }

    /// The IA of the local AS.
    pub fn localIa(self: *const Topology) Ia {
        return self.ia;
    }

    /// The underlay address of the next hop for the interface; for `INTERFACE_ANY` the address of the first border
    /// router. `error.TopologyInvalid` if no border router has the interface.
    pub fn nextUnderlayHop(self: *const Topology, ifid: IfId) Error!SocketAddr {
        for (self.border_routers) |br| {
            if (ifid == INTERFACE_ANY) return br.addr;
            if (std.mem.indexOfScalar(IfId, br.ifids, ifid) != null) return br.addr;
        }
        return error.TopologyInvalid;
    }
};

/// Frees border routers allocated with `sys.allocator`, and their interfaces.
pub fn freeBorderRouters(routers: []BorderRouter) void {
    for (routers) |br| gpa.free(br.ifids);
    gpa.free(routers);
}
