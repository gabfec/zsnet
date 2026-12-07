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

//! Fetches the paths to an AS with the endhost API of the local AS instead of a topology file:
//! `endhost_api_example [--ca <CA file>] <URL of the endhost API> <destination ISD-AS> [<TRC directory>]`.

const std = @import("std");
const zsnet = @import("zsnet");

pub fn main(init: std.process.Init.Minimal) u8 {
    var args = init.args.iterate();
    const name = args.next() orelse "endhost_api_example";
    var url = args.next();
    // An https endhost API is verified with the CA certificates of the system, or of the PEM file of --ca
    var ca_file: ?[]const u8 = null;
    if (url != null and std.mem.eql(u8, url.?, "--ca")) {
        ca_file = args.next();
        url = args.next();
    }
    const dst = args.next();
    if (url == null or dst == null) {
        zsnet.print("Usage: {s} [--ca <CA file>] <URL of the endhost API> <destination ISD-AS> [<TRC directory>]\n", .{name});
        zsnet.print("The URL is https://<host>[:<port>][/<prefix>] or http://<host>[:<port>][/<prefix>].\n", .{});
        return 1;
    }

    const dst_ia = zsnet.Ia.parse(dst.?) catch {
        zsnet.print("ERROR: Invalid destination ISD-AS: {s}\n", .{dst.?});
        return 1;
    };

    // The endhost API tells the topology the routers of the local AS, and the network fetches the paths from it
    const topology = zsnet.Topology.fromEndhostApiWithCa(url.?, null, ca_file) catch |err| {
        zsnet.print("ERROR: Topology init failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };
    defer topology.release();

    var network = zsnet.Network.init(topology);
    defer network.deinit();

    // With the TRCs of a directory, the network verifies the paths and leaves out those that cannot be verified
    if (args.next()) |trc_dir| {
        network.loadTrcs(trc_dir) catch |err| {
            zsnet.print("ERROR: Loading the TRCs failed with error code: {d}\n", .{zsnet.errorCode(err)});
            return 1;
        };
    }

    var paths = zsnet.fetchPaths(&network, dst_ia, .{ .debug = true }) catch |err| {
        zsnet.print("ERROR: Failed to fetch paths with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };
    defer paths.deinit();

    zsnet.print("\nPath lookup from {f} to {f}\n", .{ topology.localIa(), dst_ia });
    zsnet.print("{f}", .{&paths});
    return 0;
}
