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

//! The topology of the endhost API (csnet: lib/control_plane/endhost_api/topology_api.c): the endhost API tells the
//! topology the routers of the local AS, and is the API of the control plane of its networks.

const std = @import("std");
const sys = @import("../../sys.zig");
const Error = @import("../../error.zig").Error;
const Ia = @import("../../ia.zig").Ia;
const AddrFamily = @import("../../addr.zig").AddrFamily;
const sockaddr = @import("../../util/sockaddr.zig");
const IfId = @import("../path_metadata.zig").IfId;
const topology_mod = @import("../topology.zig");
const Topology = topology_mod.Topology;
const BorderRouter = topology_mod.BorderRouter;
const pb = @import("../protobuf.zig");
const connectrpc = @import("connectrpc.zig");
const endhost_api = @import("endhost_api.zig");
const proto = @import("proto.zig");

const gpa = sys.allocator;

fn borderRouterFromProto(router: proto.Router) Error!BorderRouter {
    const host_addr = connectrpc.parseAddress(router.address, false, 0) catch |e| {
        if (e == error.OutOfMemory) return e;
        return error.TopologyInvalid;
    };
    const addr = sockaddr.fromRaw(host_addr.ptr(), host_addr.len) catch return error.TopologyInvalid;
    const ifids = try gpa.alloc(IfId, try router.interfaces(null));
    _ = try router.interfaces(ifids);
    return .{ .ifids = ifids, .addr = addr };
}

// Finds the local AS from the routers: the AS if it is not null, or else the only AS of the routers. Older endhost API
// servers send no local ASes.
fn findIaOfRouters(udp: []const u8, ia: ?Ia) Error!?Ia {
    var found: ?Ia = null;
    var r = pb.Reader.init(udp);
    while (try r.next()) |f| {
        if (f.number != proto.UDP_ROUTERS) continue;
        const router_ia = Ia.fromRaw((try proto.Router.decode(try pb.Reader.expectBytes(f))).isd_as);
        if (ia) |wanted| {
            if (router_ia.raw() == wanted.raw()) found = router_ia;
        } else if (found == null or found.?.raw() == router_ia.raw()) {
            found = router_ia;
        } else {
            return null;
        }
    }
    return found;
}

// The topology of a local AS of the UDP/IP underlay: the AS if it is not null, or else the only local AS
fn topologyFromUnderlays(response: []const u8, ia: ?Ia, server_family: c_int) Error!*Topology {
    const udp = (try proto.udpUnderlay(response)) orelse return error.TopologyInvalid;

    var n_local_ases: usize = 0;
    var r = pb.Reader.init(udp);
    while (try r.next()) |f| {
        if (f.number == proto.UDP_LOCAL_ASES) n_local_ases += 1;
    }
    var local_ia: ?Ia = null;
    r = pb.Reader.init(udp);
    while (try r.next()) |f| {
        if (f.number != proto.UDP_LOCAL_ASES) continue;
        const local_as = try proto.LocalAs.decode(try pb.Reader.expectBytes(f));
        if (if (ia) |wanted| local_as.isd_as == wanted.raw() else n_local_ases == 1) local_ia = Ia.fromRaw(local_as.isd_as);
    }
    if (n_local_ases == 0) local_ia = try findIaOfRouters(udp, ia);
    const topology_ia = local_ia orelse return error.TopologyInvalid;

    var routers: std.ArrayList(BorderRouter) = .empty;
    errdefer {
        for (routers.items) |br| gpa.free(br.ifids);
        routers.deinit(gpa);
    }
    r = pb.Reader.init(udp);
    while (try r.next()) |f| {
        if (f.number != proto.UDP_ROUTERS) continue;
        const router = try proto.Router.decode(try pb.Reader.expectBytes(f));
        if (router.isd_as != topology_ia.raw()) continue;
        try routers.ensureUnusedCapacity(gpa, 1);
        routers.appendAssumeCapacity(try borderRouterFromProto(router));
    }

    // The family of the routers, or else of the endhost API
    const family: AddrFamily = if (routers.items.len > 0)
        AddrFamily.of(routers.items[0].addr.ip)
    else if (server_family == sys.AF_INET6) .inet6 else .inet;

    const border_routers = try routers.toOwnedSlice(gpa);
    errdefer topology_mod.freeBorderRouters(border_routers);
    const topology = try gpa.create(Topology);
    topology.* = .{
        .ia = topology_ia,
        .local_core = false,
        .cs_addr = .{ .ip = AddrFamily.inet.unspecified(), .port = 0 },
        .local_addr_family = family,
        .border_routers = border_routers,
        .control_plane = &endhost_api.api,
    };
    return topology;
}

// Asks the endhost API for its underlays, and takes the topology of the local AS from them
fn fetchTopology(server: *const connectrpc.Server, ia: ?Ia) Error!*Topology {
    var request: std.ArrayList(u8) = .empty;
    defer request.deinit(gpa);
    // 0 asks for all the local ASes
    try proto.encodeListUnderlaysRequest(&request, if (ia) |i| i.raw() else 0);

    const response = try server.call(proto.LIST_UNDERLAYS, request.items);
    defer gpa.free(response);
    return topologyFromUnderlays(response, ia, server.addrs[0].family());
}

/// Creates a topology with the endhost API at `url` (`https://` or `http://<host>[:<port>][/<prefix>]`), which
/// tells the topology the routers of the local AS `ia` (null if the endhost API serves only one AS), and whose networks
/// use it as the API of the control plane. An https endhost API is verified with the CA certificates of the PEM file
/// `ca_file`, or of the system if it is null. See `Topology.fromEndhostApiWithCa`.
pub fn fromEndhostApi(url: []const u8, ia: ?Ia, ca_file: ?[]const u8) Error!*Topology {
    // The IA 0 is no IA, as in the C API
    const local_ia = if (ia) |i| (if (i.raw() == 0) null else i) else null;
    var server = try connectrpc.Server.init(url, ca_file);
    errdefer server.deinit();
    const topology = try fetchTopology(&server, local_ia);
    topology.endhost_api = server;
    return topology;
}

test {
    _ = @import("topology_api_tests.zig");
}
