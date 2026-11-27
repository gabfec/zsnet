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

//! Sends a message of two buffers (gathered into one packet) to the test server (scripts/run-testserver.sh) and
//! receives the answer into three buffers.

const std = @import("std");
const zsnet = @import("zsnet");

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

    socket.connect(dst_addr, dst_ia) catch |err| {
        zsnet.print("ERROR: Socket connect failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };

    const chunk_1 = "Hello, Scion! (from Linux) ";
    const chunk_2 = "Please remember that...";
    const data = [_]zsnet.iovec_const{
        .{ .base = chunk_1, .len = chunk_1.len },
        .{ .base = chunk_2, .len = chunk_2.len },
    };

    // ### Send and Receive ###
    const sent = socket.sendMsgV(&data, .connected, zsnet.Ia.fromRaw(0), null, 0) catch |err| {
        zsnet.print("ERROR: Send failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };
    zsnet.print("[Sent {d} bytes]: '{s}', '{s}'\n", .{ sent, chunk_1, chunk_2 });

    // The last byte of each buffer stays 0, like the terminator of a C string
    var rcv_chunk_1: [14]u8 = @splat(0);
    var rcv_chunk_2: [21]u8 = @splat(0);
    var rcv_chunk_3: [100]u8 = @splat(0);
    const rcv_data = [_]zsnet.iovec{
        .{ .base = &rcv_chunk_1, .len = rcv_chunk_1.len - 1 },
        .{ .base = &rcv_chunk_2, .len = rcv_chunk_2.len - 1 },
        .{ .base = &rcv_chunk_3, .len = rcv_chunk_3.len - 1 },
    };

    const received = socket.recvMsg(&rcv_data, null, 0, null) catch |err| {
        zsnet.print("ERROR: Receive failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };
    zsnet.print("[Received {d} bytes]: '{s}', '{s}', '{s}'\n", .{
        received.len,
        std.mem.sliceTo(&rcv_chunk_1, 0),
        std.mem.sliceTo(&rcv_chunk_2, 0),
        std.mem.sliceTo(&rcv_chunk_3, 0),
    });

    zsnet.print("\nDone.\n", .{});
    return 0;
}
