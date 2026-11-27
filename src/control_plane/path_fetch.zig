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

//! `scion_path_collection_fetch` (csnet: lib/control_plane/path_collection.c): fetch the segments, combine them to
//! paths and return the collection.

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const Ia = @import("../ia.zig").Ia;
const Network = @import("network.zig").Network;
const PathCollection = @import("../common/path_collection.zig").PathCollection;
const Path = @import("../data_plane/path.zig").Path;
const PathSegment = @import("../common/path_segment.zig").PathSegment;
const freeSegments = @import("../common/path_segment.zig").freeSegments;
const segment = @import("segment.zig");
const graph = @import("graph.zig");

/// `SCION_FETCH_OPT_DEBUG`
pub const FETCH_OPT_DEBUG: u32 = 1;

fn lookupPair(network: *const Network, pair: ?segment.SplitSegments.Pair) Error![]PathSegment {
    const p = pair orelse return &.{};
    return segment.pathSegmentsLookup(network, p.src, p.dst);
}

/// Fetches the paths to `dst`: the segments are looked up at the control service of the local AS and combined to paths.
/// `error.NoPaths` if there is none; a destination in the local AS gives one empty path.
pub fn fetch(network: *const Network, dst: Ia, opt: u32) Error!PathCollection {
    const topology = network.topology;
    const src = topology.ia;

    var collection = PathCollection.init();
    errdefer collection.deinit();

    if (src == dst) {
        try collection.push(Path.empty(src));
        return collection;
    }

    const dst_is_core = try segment.dstCoreCheck(topology, src, dst);
    const split = try segment.splitSegments(src, topology.local_core, dst, dst_is_core);

    const ups = try lookupPair(network, split.up);
    defer freeSegments(ups);
    const cores = try lookupPair(network, split.core);
    defer freeSegments(cores);
    const downs = try lookupPair(network, split.down);
    defer freeSegments(downs);

    const paths = try graph.buildPaths(src, dst, topology, ups, cores, downs, opt);
    collection.deinit();
    collection = try PathCollection.fromPaths(paths);
    return collection;
}

test "fetch: the destination in the local AS gives one empty path" {
    const Topology = @import("topology.zig").Topology;
    const topo = try Topology.fromJson(
        \\{"isd_as": "1-ff00:0:111", "control_service": {"cs": {"addr": "127.0.0.1:1"}}, "border_routers": {}}
    );
    var net = Network.init(topo);
    defer net.deinit();
    topo.release();

    var paths = try fetch(&net, Ia.parse("1-ff00:0:111") catch unreachable, 0);
    defer paths.deinit();
    try std.testing.expectEqual(@as(usize, 1), paths.len());
    try std.testing.expectEqual(@as(usize, 0), paths.first().?.numHops());
}

test "fetch: a control service that is not reachable" {
    const Topology = @import("topology.zig").Topology;
    const server = @import("test_server.zig");
    const topo = try Topology.fromJson(
        \\{"isd_as": "1-ff00:0:111", "control_service": {"cs": {"addr": "127.0.0.1:1"}}, "border_routers": {}}
    );
    var net = Network.init(topo);
    defer net.deinit();
    topo.release();
    net.topology.cs_addr = try server.closedPort();

    try std.testing.expectError(error.ControlServiceConnectFail, fetch(&net, Ia.parse("1-ff00:0:110") catch unreachable, 0));
}
