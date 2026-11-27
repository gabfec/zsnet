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

//! A custom path selector that sends each packet over the next path and skips the paths that SCMP errors reported as
//! down. Sends three packets to the test server (scripts/run-testserver.sh).

const zsnet = @import("zsnet");

// The context is the index of the path to try first.
fn roundRobinSelect(ctx: ?*anyopaque, paths: *zsnet.PathCollection, current: ?*const zsnet.Path) ?*zsnet.Path {
    _ = current;
    const next: *usize = @ptrCast(@alignCast(ctx.?));

    const array = paths.items();
    if (array.len == 0) return null;

    // Use the next path that is not down, or the next path if all are down
    var chosen = next.* % array.len;
    for (0..array.len) |i| {
        const candidate = (next.* + i) % array.len;
        if (!array[candidate].isDown()) {
            chosen = candidate;
            break;
        }
    }
    next.* = chosen + 1;

    zsnet.print("[Selector] the packet goes over path {d} of {d}\n", .{ chosen, array.len });
    return array[chosen];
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

    var next_path: usize = 0;
    socket.setSelector(.{ .ctx = &next_path, .func = roundRobinSelect });

    socket.connect(dst_addr, dst_ia) catch |err| {
        zsnet.print("ERROR: Socket connect failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };

    // ### Send and Receive ###
    // Every packet asks the selector for its path, so the packets use different paths
    for (1..4) |i| {
        const tx_buf = "Hello, Scion! (from Linux)";
        const sent = socket.send(tx_buf) catch |err| {
            zsnet.print("ERROR: Send failed with error code: {d}\n", .{zsnet.errorCode(err)});
            return 1;
        };
        zsnet.print("[Sent packet {d}, {d} bytes]: \"{s}\"\n", .{ i, sent, tx_buf });

        var rx_buf: [200]u8 = undefined;
        const received = socket.recv(rx_buf[0 .. rx_buf.len - 1]) catch |err| {
            zsnet.print("ERROR: Receive failed with error code: {d}\n", .{zsnet.errorCode(err)});
            return 1;
        };
        zsnet.print("[Received {d} bytes]: \"{s}\"\n\n", .{ received, rx_buf[0..received] });
    }

    zsnet.print("\nDone.\n", .{});
    return 0;
}
