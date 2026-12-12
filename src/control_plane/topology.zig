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
//! (`endhost_api/topology_api.zig`).

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const Ia = @import("../ia.zig").Ia;
const AddrFamily = @import("../addr.zig").AddrFamily;
const SocketAddr = @import("../addr.zig").SocketAddr;
const IfId = @import("path_metadata.zig").IfId;
const ControlPlane = @import("control_plane.zig").ControlPlane;
const topology_file = @import("control_service/topology_file.zig");
const topology_api = @import("endhost_api/topology_api.zig");
const connectrpc = @import("endhost_api/connectrpc.zig");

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
    /// and whose networks use it as the API of the control plane. `url` is `https://<host>[:<port>][/<prefix>]` (port
    /// 443 by default) or `http://<host>[:<port>][/<prefix>]` (port 80 by default), where the host is an IPv4 address,
    /// an IPv6 address in brackets or a name. `ia` is the local AS, or null if the endhost API serves only one AS. With an https URL, the library uses TLS 1.2 or 1.3 and verifies
    /// that the certificate of the endhost API is valid for the host of the URL with the CA certificates of the
    /// system: the PEM file of SSL_CERT_FILE if it is set, or else the first bundle of the system that exists (such as
    /// /etc/ssl/certs/ca-certificates.crt or /etc/ssl/cert.pem), on the ESP32 the certificate bundle of ESP-IDF
    /// (CONFIG_MBEDTLS_CERTIFICATE_BUNDLE, else `error.NotSupported`); see `fromEndhostApiWithCa` for other CA
    /// certificates. An http URL does not authenticate the endhost API, which must then be reached over a trusted
    /// network, such as the loopback interface of the host.
    ///
    /// `error.AddrInvalid` for an invalid URL, `error.ControlServiceConnectFail` if the name of the host has no address,
    /// cannot be looked up, or the endhost API cannot be reached, or if the TLS handshake fails (for example as the
    /// certificate cannot be verified), `error.FileNotFound` if the CA certificates of the system cannot be read,
    /// `error.TopologyInvalid` if the endhost API does not serve the AS, or serves several ASes and `ia` is null.
    /// Returns a topology with one reference.
    pub fn fromEndhostApi(url: []const u8, ia: ?Ia) Error!*Topology {
        return topology_api.fromEndhostApi(url, ia, null);
    }

    /// Like `fromEndhostApi`, but verifies the certificate of an https endhost API with the CA certificates of the PEM
    /// file `ca_file` instead of those of the system (null for those of the system), for example with the CA of a
    /// private PKI. The file is read once and not used for an http URL. Also `error.FileNotFound` if
    /// it cannot be read, and `error.TlsSetupFail` if it has no valid certificate.
    pub fn fromEndhostApiWithCa(url: []const u8, ia: ?Ia, ca_file: ?[]const u8) Error!*Topology {
        return topology_api.fromEndhostApi(url, ia, ca_file);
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
