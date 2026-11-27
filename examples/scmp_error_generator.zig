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

//! Answers every UDP packet it receives on 127.0.0.100:31002 with an SCMP error (destination unreachable), for
//! scmp_error.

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

    const src_addr: zsnet.SocketAddr = .{ .ip = zsnet.Ip.parse("127.0.0.100").?, .port = 31002 };

    while (true) {
        replyWithScmpError(&network, src_addr) catch return 1;
    }
}

/// Receives a packet and answers it with an SCMP error. The errors are printed here.
fn replyWithScmpError(network: *const zsnet.Network, src_addr: zsnet.SocketAddr) error{Failed}!void {
    var path = zsnet.Path.initReceiving(zsnet.Ia.fromRaw(0)) catch |err| {
        zsnet.print("ERROR: Path creation failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return error.Failed;
    };
    defer path.deinit();

    const sender = try receive(network, src_addr, &path);

    const socket = zsnet.Socket.open(.inet, .scmp, network) catch |err| {
        zsnet.print("ERROR: SCMP socket setup failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return error.Failed;
    };
    defer socket.destroy();

    socket.bind(src_addr) catch |err| {
        zsnet.print("ERROR: SCMP socket bind failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return error.Failed;
    };

    // Destination Unreachable (type 1) with Code 4 (Port unreachable), no checksum and no quoted packet
    const scmp_data = [_]u8{ 1, 4, 0, 0, 0, 0, 0, 0 };

    path.reverse() catch |err| {
        zsnet.print("ERROR: Reversing path failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return error.Failed;
    };

    _ = socket.sendTo(&scmp_data, sender.src, sender.src_ia, &path) catch |err| {
        zsnet.print("ERROR: Send failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return error.Failed;
    };

    zsnet.print("Replied with SCMP error\n", .{});
}

/// Receives a UDP packet on a socket of its own, which is closed again so that the SCMP socket can bind to the
/// address. The path of the packet is stored in `path`.
fn receive(network: *const zsnet.Network, src_addr: zsnet.SocketAddr, path: *zsnet.Path) error{Failed}!zsnet.RecvMsg {
    const socket = zsnet.Socket.open(.inet, .udp, network) catch |err| {
        zsnet.print("ERROR: Socket setup failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return error.Failed;
    };
    defer socket.destroy();

    socket.bind(src_addr) catch |err| {
        zsnet.print("ERROR: Socket bind failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return error.Failed;
    };

    var rx_buf: [200]u8 = undefined;
    return socket.recvFrom(rx_buf[0 .. rx_buf.len - 1], path) catch |err| {
        zsnet.print("ERROR: Receive failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return error.Failed;
    };
}
