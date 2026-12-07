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

//! C API: the topology. Owner: NET.
//!
//! Exports (include/scion/scion_topology.h): scion_topology_from_file, scion_topology_from_endhost_api,
//! scion_topology_from_endhost_api_with_ca, scion_topology_get_local_ia, scion_topology_free
//!
//! `struct scion_topology *` is a `*Topology` (reference counted: `scion_topology_free` is `release`).

const std = @import("std");
const err = @import("../error.zig");
const Topology = @import("../control_plane/topology.zig").Topology;
const Ia = @import("../ia.zig").Ia;

/// Initializes a topology from a file.
pub export fn scion_topology_from_file(topology: **Topology, path: ?[*:0]const u8) callconv(.c) c_int {
    const p = path orelse return err.code(error.FileNotFound);
    topology.* = Topology.fromFile(std.mem.span(p)) catch |e| return err.code(e);
    return 0;
}

/// Initializes a topology with the endhost API of the local AS at a URL, for the local AS `ia` (0 if the endhost API
/// serves only one AS).
pub export fn scion_topology_from_endhost_api(topology: **Topology, url: [*:0]const u8, ia: u64) callconv(.c) c_int {
    topology.* = Topology.fromEndhostApi(std.mem.span(url), if (ia == 0) null else Ia.fromRaw(ia)) catch |e| return err.code(e);
    return 0;
}

/// Like scion_topology_from_endhost_api, but an https endhost API is verified with the CA certificates of the PEM file
/// `ca_file` (NULL for those of the system).
pub export fn scion_topology_from_endhost_api_with_ca(topology: **Topology, url: [*:0]const u8, ia: u64, ca_file: ?[*:0]const u8) callconv(.c) c_int {
    const ca: ?[]const u8 = if (ca_file) |f| std.mem.span(f) else null;
    topology.* = Topology.fromEndhostApiWithCa(std.mem.span(url), if (ia == 0) null else Ia.fromRaw(ia), ca) catch |e| return err.code(e);
    return 0;
}

/// Gets the IA of the local AS from the topology.
pub export fn scion_topology_get_local_ia(topo: *const Topology) callconv(.c) u64 {
    return topo.localIa().raw();
}

/// Frees a topology (the networks that were created from it keep it alive).
pub export fn scion_topology_free(topo: ?*Topology) callconv(.c) void {
    if (topo) |t| t.release();
}

const testing = std.testing;
const sys = @import("../sys.zig");

test "scion_topology_from_file" {
    var topo: *Topology = undefined;
    try testing.expectEqual(@as(c_int, 0), scion_topology_from_file(&topo, "minimal.json"));
    defer scion_topology_free(topo);
    try testing.expectEqual(@as(u64, 0x1ff0000000111), scion_topology_get_local_ia(topo));
}

test "scion_topology_from_file: errors" {
    var topo: *Topology = undefined;
    try testing.expectEqual(err.code(error.FileNotFound), scion_topology_from_file(&topo, "/nonexistent/topology.json"));
    try testing.expectEqual(err.code(error.FileNotFound), scion_topology_from_file(&topo, null));
    try testing.expectEqual(err.code(error.TopologyInvalid), scion_topology_from_file(&topo, "invalid_json.json"));
    try testing.expectEqual(err.code(error.TopologyInvalid), scion_topology_from_file(&topo, "empty.json"));
    try testing.expectEqual(err.code(error.TopologyInvalid), scion_topology_from_file(&topo, "missing_isd_as.json"));
}

test "scion_topology_from_endhost_api: invalid URLs" {
    var topo: *Topology = undefined;
    try testing.expectEqual(err.code(error.FileNotFound), scion_topology_from_endhost_api_with_ca(&topo, "https://10.0.0.1", 0, "/nonexistent/ca.pem"));
    try testing.expectEqual(err.code(error.AddrInvalid), scion_topology_from_endhost_api(&topo, "ftp://10.0.0.1", 0));
    try testing.expectEqual(err.code(error.AddrInvalid), scion_topology_from_endhost_api(&topo, "http://", 0x1ff0000000111));
}

test "scion_topology_free accepts NULL" {
    scion_topology_free(null);
    _ = sys.allocator;
}
