// Copyright 2024 ETH Zurich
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

//! Fetches the paths to 2-ff00:0:222 and prints them. With a directory of TRCs as argument (for example
//! network/scion-testnet/topos/default/certs), the network verifies the paths and leaves out those it cannot verify.

const std = @import("std");
const zsnet = @import("zsnet");

pub fn main(init: std.process.Init.Minimal) u8 {
    zsnet.print("\nHello SCION on Linux\n", .{});

    const topology = zsnet.Topology.fromFile("../topology/topology.json") catch |err| {
        zsnet.print("ERROR: Topology init failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };
    defer topology.release();

    var network = zsnet.Network.init(topology);
    defer network.deinit();

    // With the TRCs of a directory, the network verifies the paths and leaves out those that cannot be verified
    var args = init.args.iterate();
    _ = args.skip();
    if (args.next()) |trc_dir| {
        network.loadTrcs(trc_dir) catch |err| {
            zsnet.print("ERROR: Loading the TRCs failed with error code: {d}\n", .{zsnet.errorCode(err)});
            return 1;
        };
    }

    // ### Showpaths  Example ###
    const dst_ia = zsnet.Ia.parse("2-ff00:0:222") catch unreachable;

    var paths = zsnet.fetchPaths(&network, dst_ia, .{ .debug = true }) catch |err| {
        zsnet.print("ERROR: Failed to fetch paths with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };
    defer paths.deinit();

    zsnet.print("\nPath lookup from {f} to {f}\n", .{ topology.localIa(), dst_ia });
    zsnet.print("{f}", .{&paths});

    zsnet.print("\nDone.\n", .{});
    return 0;
}
