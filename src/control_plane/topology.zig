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

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const Ia = @import("../ia.zig").Ia;
const AddrFamily = @import("../addr.zig").AddrFamily;
const SocketAddr = @import("../addr.zig").SocketAddr;
const Ip = @import("../addr.zig").Ip;
const IfId = @import("path_metadata.zig").IfId;
const json = @import("json.zig");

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
    /// The address of the control service.
    cs_addr: SocketAddr,
    local_addr_family: AddrFamily,
    /// Allocated with `sys.allocator`.
    border_routers: []BorderRouter,
    refs: usize = 1,

    /// Loads a topology file (`topology.json`) with the validation and the error codes of csnet
    /// (`error.FileNotFound`, `error.TopologyInvalid`). Returns a topology with one reference.
    pub fn fromFile(path: []const u8) Error!*Topology {
        const contents = sys.readFile(path) catch |e| switch (e) {
            error.FileNotFound => return error.FileNotFound,
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.TopologyInvalid,
        };
        defer gpa.free(contents);
        return fromJson(contents);
    }

    /// Parses the JSON of a topology file. Returns a topology with one reference.
    pub fn fromJson(text: []const u8) Error!*Topology {
        var doc = json.Document.parse(text) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.JsonInvalid => return error.TopologyInvalid,
        };
        defer doc.deinit();
        const root = json.Document.root;
        if (doc.tag(root) != .object) return error.TopologyInvalid;

        var local_core = false;
        if (doc.get(root, "attributes")) |attrs| {
            if (doc.tag(attrs) == .array) {
                var it = doc.firstChild(attrs);
                while (it) |a| : (it = doc.nextSibling(a)) {
                    if (doc.string(a)) |s| {
                        if (std.mem.eql(u8, s, "core")) local_core = true;
                    }
                }
            }
        }

        const ia_text = doc.string(doc.get(root, "isd_as")) orelse return error.TopologyInvalid;
        const ia = Ia.parse(ia_text) catch return error.TopologyInvalid;

        const cs_addr = try parseControlService(&doc, doc.get(root, "control_service"));
        const border_routers = try parseBorderRouters(&doc, doc.get(root, "border_routers"));
        errdefer freeBorderRouters(border_routers);

        const topology = try gpa.create(Topology);
        topology.* = .{
            .ia = ia,
            .local_core = local_core,
            .cs_addr = cs_addr,
            // The address family of the control service is the address family of the topology.
            .local_addr_family = AddrFamily.of(cs_addr.ip),
            .border_routers = border_routers,
        };
        return topology;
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

fn freeBorderRouters(routers: []BorderRouter) void {
    for (routers) |br| gpa.free(br.ifids);
    gpa.free(routers);
}

/// Parses an address of the form `1.2.3.4:80` or `[::1]:80`.
pub fn parseAddress(s: []const u8) Error!SocketAddr {
    const colon = std.mem.lastIndexOfScalar(u8, s, ':') orelse return error.TopologyInvalid;
    const ip_str = s[0..colon];
    const port_str = s[colon + 1 ..];
    var ip: Ip = undefined;
    if (std.mem.indexOfScalar(u8, ip_str, '[') != null and std.mem.indexOfScalar(u8, ip_str, ']') != null) {
        // IPv6, which was "[IP]:Port"
        if (ip_str.len < 2 or ip_str[0] != '[' or ip_str[ip_str.len - 1] != ']') return error.TopologyInvalid;
        ip = Ip.parse(ip_str[1 .. ip_str.len - 1]) orelse return error.TopologyInvalid;
        if (ip != .v6) return error.TopologyInvalid;
    } else {
        ip = Ip.parse(ip_str) orelse return error.TopologyInvalid;
        if (ip != .v4) return error.TopologyInvalid;
    }
    const port = std.fmt.parseInt(u16, port_str, 10) catch return error.TopologyInvalid;
    return .{ .ip = ip, .port = port };
}

fn parseControlService(doc: *const json.Document, value: ?u32) Error!SocketAddr {
    const services = value orelse return error.TopologyInvalid;
    if (doc.tag(services) != .object) return error.TopologyInvalid;
    // The JSON structure would allow multiple control services, but currently only 1 is supported.
    var it = doc.members(services);
    const first = it.next() orelse return error.TopologyInvalid;
    const addr = doc.string(doc.get(first.value, "addr")) orelse return error.TopologyInvalid;
    return parseAddress(addr);
}

fn parseBorderRouters(doc: *const json.Document, value: ?u32) Error![]BorderRouter {
    const routers = value orelse return error.TopologyInvalid;
    if (doc.tag(routers) != .object) return error.TopologyInvalid;

    var list: std.ArrayList(BorderRouter) = .empty;
    errdefer {
        for (list.items) |br| gpa.free(br.ifids);
        list.deinit(gpa);
    }
    var it = doc.members(routers);
    while (it.next()) |router| {
        const internal = doc.string(doc.get(router.value, "internal_addr")) orelse return error.TopologyInvalid;
        const addr = try parseAddress(internal);
        const interfaces = doc.get(router.value, "interfaces") orelse return error.TopologyInvalid;
        if (doc.tag(interfaces) != .object) return error.TopologyInvalid;

        // The interface ids are the keys of the interfaces object.
        var ifids: std.ArrayList(IfId) = .empty;
        errdefer ifids.deinit(gpa);
        var ifit = doc.members(interfaces);
        while (ifit.next()) |interface| {
            const id = std.fmt.parseInt(IfId, doc.text(interface.key), 10) catch return error.TopologyInvalid;
            try ifids.append(gpa, id);
        }
        const owned = try ifids.toOwnedSlice(gpa);
        errdefer gpa.free(owned);
        try list.append(gpa, .{ .ifids = owned, .addr = addr });
    }
    return list.toOwnedSlice(gpa);
}

test {
    _ = @import("topology_tests.zig");
}
