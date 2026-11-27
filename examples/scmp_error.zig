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

//! Shows how a socket reports the SCMP errors it receives: sends a packet to scmp_error_generator (run it first),
//! which answers with an SCMP error, and prints the error.

const std = @import("std");
const zsnet = @import("zsnet");

// The context is a bool that tells whether an SCMP error was received
fn handleScmpError(ctx: ?*anyopaque, err: *const zsnet.ScmpError) void {
    const received_scmp: *bool = @ptrCast(@alignCast(ctx.?));
    zsnet.print("SCMP error message received (type: {d}, code: {d})\n", .{ @backingInt(err.kind), err.code });

    switch (err.info) {
        .packet_too_big => |info| zsnet.print("  MTU: {d}\n", .{info.mtu}),
        .parameter_problem => |info| zsnet.print("  Pointer: {d}\n", .{info.pointer}),
        .external_interface_down => |info| {
            zsnet.print("  Originator: {f}\n", .{info.ia});
            zsnet.print("  Interface: {d}\n", .{info.interface});
        },
        .internal_connectivity_down => |info| {
            zsnet.print("  Originator: {f}\n", .{info.ia});
            zsnet.print("  Ingress interface: {d}\n", .{info.ingress_interface});
            zsnet.print("  Egress interface: {d}\n", .{info.egress_interface});
        },
        // Destination unreachable has no more information, the other types are not errors
        .none => {},
    }

    zsnet.print("  Quoted packet: {d} bytes\n", .{err.packet.len});

    received_scmp.* = true;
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

    const dst_addr: zsnet.SocketAddr = .{ .ip = zsnet.Ip.parse("127.0.0.100").?, .port = 31002 };
    const dst_ia = topology.localIa();

    const socket = zsnet.Socket.open(.inet, .udp, &network) catch |err| {
        zsnet.print("ERROR: Socket setup failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };
    defer socket.destroy();

    var received_scmp = false;
    socket.setScmpErrorHandler(.{ .ctx = &received_scmp, .func = handleScmpError });

    const timeout: std.posix.timeval = .{ .sec = 3, .usec = 0 };
    socket.setOption(std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, timeout) catch |err| {
        zsnet.print("ERROR: Setting SO_RCVTIMEO failed with error code: {d}\n", .{zsnet.errorCode(err)});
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

    // The SCMP error is not data: the socket calls the handler and the receive times out
    var rx_buf: [200]u8 = undefined;
    if (socket.recv(rx_buf[0 .. rx_buf.len - 1])) |received| {
        zsnet.print("ERROR: Receive failed with error code: {d}\n", .{received});
        return 1;
    } else |err| if (err != error.WouldBlock) {
        zsnet.print("ERROR: Receive failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    }

    if (!received_scmp) {
        zsnet.print("ERROR: Did not receive SCMP error message: {d}\n", .{zsnet.errorCode(error.WouldBlock)});
        return 1;
    }

    zsnet.print("\nDone.\n", .{});
    return 0;
}
