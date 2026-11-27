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

//! Gets the timestamps of a sent and of a received packet. The program sends a packet to itself, so no server is
//! needed. Run it with the name of a network interface (for example "eth0", with the privilege to administer the
//! network) to try the timestamps of the hardware.

const std = @import("std");
const zsnet = @import("zsnet");

const timestamp = zsnet.timestamp;

fn levelName(level: timestamp.Level) []const u8 {
    return switch (level) {
        .user => "user space",
        .kernel => "kernel",
        .hardware => "hardware",
    };
}

fn printTimestamp(name: []const u8, t: timestamp.Timestamp) void {
    zsnet.print("{s} timestamp: {d}.{d:0>9} s ({s})\n", .{ name, t.time.sec, @as(u32, @intCast(t.time.nsec)), levelName(t.level) });
}

pub fn main(init: std.process.Init) u8 {
    zsnet.print("\nHello SCION on Linux\n\n", .{});

    const topology = zsnet.Topology.fromFile("../topology/topology.json") catch |err| {
        zsnet.print("ERROR: Topology init failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };
    defer topology.release();

    var network = zsnet.Network.init(topology);
    defer network.deinit();

    // The program sends a packet to itself, so no server is needed. The packet stays in the local AS.
    const addr: zsnet.SocketAddr = .{ .ip = zsnet.Ip.parse("127.0.0.100").?, .port = 31000 };
    const ia = topology.localIa();

    const socket = zsnet.Socket.open(.inet, .udp, &network) catch |err| {
        zsnet.print("ERROR: Socket setup failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };
    defer socket.destroy();

    socket.bind(addr) catch |err| {
        zsnet.print("ERROR: Socket bind failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };

    // ### Timestamps ###
    // Hardware timestamps need a network card that supports them and are enabled for its interface. Run the example
    // with the name of the interface, for example "eth0", and with the privilege to administer the network.
    var is_hardware_enabled = false;
    var args = init.minimal.args.iterate();
    _ = args.skip();
    if (args.next()) |interface| {
        if (timestamp.setHwTimestamping(interface, true)) {
            is_hardware_enabled = true;
        } else |err| {
            zsnet.print("WARNING: Hardware timestamping of {s} failed with error code: {d} ({s})\n", .{ interface, zsnet.errorCode(err), zsnet.errorMessage(err) });
        }
    }

    // The kernel timestamps the packets of the socket if it is asked for, on Linux. Otherwise, the timestamps are taken
    // in user space.
    const level: timestamp.Level = if (is_hardware_enabled) .hardware else .kernel;
    timestamp.setLevel(socket, level) catch |err| {
        zsnet.print("WARNING: Timestamping of the socket failed with error code: {d} ({s})\n", .{ zsnet.errorCode(err), zsnet.errorMessage(err) });
    };

    // The kernel enables the timestamps of received packets in the background when the first socket asks for them.
    // A packet that arrives right away may not have one.
    init.io.sleep(.fromMilliseconds(50), .awake) catch {};
    zsnet.print("Hardware timestamps are {s}.\n\n", .{if (is_hardware_enabled) "enabled" else "not enabled"});

    // ### Send and Receive ###
    // The kernel timestamps the sent packet on its own, so `sendTo` is enough. The timestamp is not part of the
    // message.
    const tx_buf = "Hello, Scion! (from Linux)";
    const sent = socket.sendTo(tx_buf, addr, ia, null) catch |err| {
        zsnet.print("ERROR: Send failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };
    zsnet.print("[Sent {d} bytes]: \"{s}\"\n", .{ sent, tx_buf });

    // The timestamp of a received packet is returned in the control data of the received message, so the packet is
    // received with `recvMsg`.
    var rx_buf: [200]u8 = undefined;
    var control: timestamp.RxControlBuffer = .{};
    const iov = [_]zsnet.iovec{.{ .base = &rx_buf, .len = rx_buf.len - 1 }};
    const msg = socket.recvMsg(&iov, &control.bytes, 0, null) catch |err| {
        zsnet.print("ERROR: Receive failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };
    zsnet.print("[Received {d} bytes]: \"{s}\"\n\n", .{ msg.len, rx_buf[0..msg.len] });

    // ### Get the timestamps ###
    // The kernel keeps the timestamp of the sent packet on the socket until it is read here.
    // The best timestamp the kernel provided is returned. If it provided none, the level says that the time was taken
    // in user space.
    const tx_timestamp = timestamp.getTx(socket, 1000) catch |err| {
        zsnet.print("ERROR: Getting the transmit timestamp failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };
    printTimestamp("Transmit", tx_timestamp);

    const rx_timestamp = timestamp.getRx(socket, control.bytes[0..msg.controllen]) catch |err| {
        zsnet.print("ERROR: Getting the receive timestamp failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };
    printTimestamp("Receive ", rx_timestamp);

    // Two timestamps can only be compared if they were taken with the same clock. The clock of the hardware is not
    // related to the system time, but its timestamps of the same network card can be compared with each other.
    if (tx_timestamp.level == rx_timestamp.level) {
        const elapsed_us = @as(f64, @floatFromInt(rx_timestamp.time.sec - tx_timestamp.time.sec)) * 1e6 +
            @as(f64, @floatFromInt(rx_timestamp.time.nsec - tx_timestamp.time.nsec)) / 1e3;
        zsnet.print("\nThe packet took {d:.1} us ({s} timestamps).\n", .{ elapsed_us, levelName(tx_timestamp.level) });
    } else {
        zsnet.print("\nThe timestamps are of different clocks and cannot be compared.\n", .{});
    }

    zsnet.print("\nDone.\n", .{});
    return 0;
}
