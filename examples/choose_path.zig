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

//! Sends a packet to the test server (scripts/run-testserver.sh) over a path that it chooses: the first one with 8
//! hops and an MTU of 1400.

const zsnet = @import("zsnet");

fn selectPath(_: ?*anyopaque, path: *zsnet.Path) bool {
    const metadata = path.metadata orelse return false;
    return path.numHops() == 8 and metadata.mtu == 1400;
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

    // ### Select path and set path ###
    var paths = zsnet.fetchPaths(&network, dst_ia, .{ .debug = true }) catch |err| {
        zsnet.print("ERROR: Failed to fetch paths with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };
    defer paths.deinit();

    const path = paths.find(.{ .func = selectPath }) orelse {
        zsnet.print("ERROR: Failed to find path meeting criteria\n", .{});
        return 1;
    };

    // ### Send and Receive ###
    const tx_buf = "Hello, Scion!";
    zsnet.print("Using Path:\n{f}", .{path});
    const sent = socket.sendTo(tx_buf, dst_addr, dst_ia, path) catch |err| {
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

    return 0;
}
