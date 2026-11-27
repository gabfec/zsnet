// Copyright 2025 ETH Zurich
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

//! Sends a packet to the test server (scripts/run-testserver.sh) with a custom path policy: only the paths with 9
//! hops, the one with the highest MTU first.

const std = @import("std");
const zsnet = @import("zsnet");

// The context is the number of hops that a path must have
fn hasNumHops(ctx: ?*anyopaque, path: *zsnet.Path) bool {
    const num_hops: *const usize = @ptrCast(@alignCast(ctx.?));
    return path.numHops() == num_hops.*;
}

fn mtuOf(path: *const zsnet.Path) u32 {
    return if (path.metadata) |m| m.mtu else 0;
}

fn compareMtu(_: ?*anyopaque, path_one: *zsnet.Path, path_two: *zsnet.Path) i32 {
    return switch (std.math.order(mtuOf(path_one), mtuOf(path_two))) {
        .lt => -1,
        .eq => 0,
        .gt => 1,
    };
}

// The context is the number of hops that a path must have
fn policyFn(ctx: ?*anyopaque, paths: *zsnet.PathCollection) void {
    // only use paths that have exactly the required number of hops
    paths.retain(.{ .ctx = ctx, .func = hasNumHops });
    // sort paths with descending MTU (the order stays as it is if there is no memory for sorting)
    paths.sortBy(.{ .func = compareMtu, .ascending = false }) catch {};
}

pub fn main() u8 {
    zsnet.print("\nHello SCION on Linux\n\n", .{});

    const topology = zsnet.Topology.fromFile("../topology/topology.json") catch |err| {
        zsnet.print("ERROR: Topology init failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };
    defer topology.release();

    var network = zsnet.Network.init(topology);
    defer network.deinit();

    const dst_addr: zsnet.SocketAddr = .{ .ip = zsnet.Ip.parse("fd00:f00d:cafe::7f00:55").?, .port = 31000 };
    const dst_ia = zsnet.Ia.parse("2-ff00:0:222") catch unreachable;

    const socket = zsnet.Socket.open(.inet, .udp, &network) catch |err| {
        zsnet.print("ERROR: Socket setup failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };
    defer socket.destroy();

    socket.setDebug(true);

    var num_hops: usize = 9;
    socket.setPolicy(.{ .ctx = &num_hops, .func = policyFn }) catch |err| {
        zsnet.print("ERROR: Setting socket policy failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };

    socket.connect(dst_addr, dst_ia) catch |err| {
        zsnet.print("ERROR: Socket connect failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };

    // ### Send and Receive ###
    const tx_buf = "Hello, Scion! (from Linux)";
    const sent = socket.send(tx_buf) catch |err| {
        zsnet.print("ERROR: Send failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };
    zsnet.print("[Sent {d} bytes]: \"{s}\"\n", .{ sent, tx_buf });

    var rx_buf: [200]u8 = undefined;
    const received = socket.recv(rx_buf[0 .. rx_buf.len - 1]) catch |err| {
        zsnet.print("ERROR: Receive failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };
    zsnet.print("[Received {d} bytes]: \"{s}\"\n", .{ received, rx_buf[0..received] });

    zsnet.print("\nDone.\n", .{});
    return 0;
}
