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

//! A server that answers every packet it receives on port 31001 with the same data, over the reversed path of the
//! packet. It needs no network: the paths come with the packets. Run scripts/run-testclient.sh to send it a packet.

const zsnet = @import("zsnet");

pub fn main() u8 {
    const socket = zsnet.Socket.open(.inet, .udp, null) catch |err| {
        zsnet.print("ERROR: Socket setup failed with error code: {d}", .{zsnet.errorCode(err)});
        return 1;
    };
    defer socket.destroy();

    const src_addr: zsnet.SocketAddr = .{ .ip = zsnet.Ip.parse("0.0.0.0").?, .port = 31001 };
    socket.bind(src_addr) catch |err| {
        zsnet.print("ERROR: Failed to bind with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };

    // The path of every packet is stored in the same path, so receiving does not allocate memory
    var path = zsnet.Path.initReceiving(zsnet.Ia.fromRaw(0)) catch |err| {
        zsnet.print("ERROR: Path creation failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };
    defer path.deinit();

    while (true) {
        var rx_buf: [200]u8 = undefined;
        const msg = socket.recvFrom(rx_buf[0 .. rx_buf.len - 1], &path) catch |err| {
            zsnet.print("ERROR: Receive failed with error code: {d}\n", .{zsnet.errorCode(err)});
            continue;
        };
        const data = rx_buf[0..msg.len];
        zsnet.print("[Received {d} bytes]: \"{s}\"\n", .{ msg.len, data });

        path.reverse() catch {
            zsnet.print("ERROR: reverse failed with error code: {d}\n", .{msg.len});
            continue;
        };

        const sent = socket.sendTo(data, msg.src, msg.src_ia, &path) catch |err| {
            zsnet.print("ERROR: Send failed with error code: {d}\n", .{zsnet.errorCode(err)});
            continue;
        };
        zsnet.print("[Sent {d} bytes]: \"{s}\"\n", .{ sent, data });
    }
}
