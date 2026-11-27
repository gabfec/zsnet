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

//! The tests of `timestamp.zig` (csnet: tests/unit/data_plane/test_timestamp.c). The kernel only timestamps packets
//! on Linux, so the other platforms only run the tests of the user level.

const std = @import("std");
const testing = std.testing;
const sys = @import("../sys.zig");
const timestamp = @import("timestamp.zig");
const Timestamp = timestamp.Timestamp;
const TimestampLevel = timestamp.TimestampLevel;
const socket = @import("socket.zig");
const Socket = socket.Socket;
const fx = @import("socket_fixture.zig");
const Fixture = fx.Fixture;

fn skipUnlessLinux() !void {
    if (!sys.is_linux) return error.SkipZigTest;
}

fn skipOnLinux() !void {
    if (sys.is_linux) return error.SkipZigTest;
}

fn ns(t: sys.timespec) i128 {
    return @as(i128, t.sec) * std.time.ns_per_s + t.nsec;
}

fn now() i128 {
    return ns(sys.realtime());
}

// Checks that a timestamp was taken between two readings of the clock.
fn expectTakenBetween(time: sys.timespec, before: i128, after: i128) !void {
    try testing.expect(ns(time) >= before);
    try testing.expect(after >= ns(time));
}

fn sendPacket(f: *const Fixture, sender: *Socket, receiver: *const Socket) !void {
    const to = fx.boundAddress(receiver);
    try testing.expectEqual(1, try fx.sendTo(sender, "x", to, f.ia()));
}

// Sends a packet from one socket to another and receives it with the control messages. Returns the length of the
// control messages.
fn sendAndReceive(f: *const Fixture, sender: *Socket, receiver: *Socket, control: ?[]u8) !usize {
    try sendPacket(f, sender, receiver);
    var buf: [16]u8 = undefined;
    var iov = [_]sys.iovec{.{ .base = &buf, .len = buf.len }};
    const msg = try receiver.recvMsg(&iov, control, 0, null);
    try testing.expectEqual(1, msg.len);
    return msg.controllen;
}

fn setTimestamping(sock: *Socket, flags: u32) !void {
    const v: i32 = @bitCast(flags);
    try sock.setOpt(sys.SOL_SOCKET, sys.ext.SO_TIMESTAMPING, std.mem.asBytes(&v));
}

fn getTimestamping(sock: *const Socket) !u32 {
    var v: i32 = undefined;
    try testing.expectEqual(4, try sock.getOpt(sys.SOL_SOCKET, sys.ext.SO_TIMESTAMPING, std.mem.asBytes(&v)));
    return @bitCast(v);
}

fn transmitTimestamping() u32 {
    // The flags to timestamp the sent packets with the clock of the system, and to number them.
    const x = sys.ext;
    return x.SOF_TIMESTAMPING_SOFTWARE | x.SOF_TIMESTAMPING_TX_SOFTWARE | x.SOF_TIMESTAMPING_OPT_ID;
}

fn ctrl(c: *fx.ControlBuffer) []u8 {
    return c.bytes[0..timestamp.cmsgSpace(timestamp.SCM_TIMESTAMPING_LEN)];
}

test "receive_timestamp_without_the_kernel" {
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.boundUdp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    fx.setReceiveTimeout(receiver, 1000);

    const before = now();
    const controllen = try sendAndReceive(&f, sender, receiver, null);
    try testing.expectEqual(0, controllen);

    // The kernel did not provide a timestamp, so the time is taken in user space.
    const t = try timestamp.getRx(receiver, &.{});
    const after = now();
    try testing.expectEqual(TimestampLevel.user, t.level);
    try expectTakenBetween(t.time, before, after);
}

test "transmit_timestamp_without_the_kernel" {
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.boundUdp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();

    const before = now();
    try sendPacket(&f, sender, receiver);

    // The time is the one just before sending.
    const t = try timestamp.getTx(sender, 1000);
    const after = now();
    try testing.expectEqual(TimestampLevel.user, t.level);
    try expectTakenBetween(t.time, before, after);
}

test "receive_timestamp_of_the_kernel" {
    try skipUnlessLinux();
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.boundUdp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    fx.setReceiveTimeout(receiver, 1000);

    const x = sys.ext;
    try setTimestamping(receiver, x.SOF_TIMESTAMPING_SOFTWARE | x.SOF_TIMESTAMPING_RX_SOFTWARE);
    fx.waitForKernelTimestamping();

    // The buffer for programs fits the control message of the timestamps
    var control: timestamp.RxControlBuffer = .{};
    const before = now();
    const controllen = try sendAndReceive(&f, sender, receiver, &control.bytes);

    const t = try timestamp.getRx(receiver, control.bytes[0..controllen]);
    const after = now();
    try testing.expectEqual(TimestampLevel.kernel, t.level);
    try expectTakenBetween(t.time, before, after);
}

test "receive_timestamp_of_the_hardware_flags" {
    try skipUnlessLinux();
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.boundUdp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    fx.setReceiveTimeout(receiver, 1000);

    // The kernel accepts the flags without a network card that supports them, and still gives the system clock.
    const x = sys.ext;
    try setTimestamping(receiver, x.SOF_TIMESTAMPING_SOFTWARE | x.SOF_TIMESTAMPING_RX_SOFTWARE |
        x.SOF_TIMESTAMPING_RAW_HARDWARE | x.SOF_TIMESTAMPING_RX_HARDWARE);
    fx.waitForKernelTimestamping();

    var control: fx.ControlBuffer = .{};
    const controllen = try sendAndReceive(&f, sender, receiver, ctrl(&control));

    const t = try timestamp.getRx(receiver, control.bytes[0..controllen]);
    try testing.expectEqual(TimestampLevel.kernel, t.level);
}

test "transmit_timestamp_of_the_kernel" {
    try skipUnlessLinux();
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.boundUdp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    try setTimestamping(sender, transmitTimestamping());

    try testing.expectError(error.NoTimestamp, timestamp.getTx(sender, 0));

    const before = now();
    try sendPacket(&f, sender, receiver);

    const t = try timestamp.getTx(sender, 1000);
    const after = now();
    try testing.expectEqual(TimestampLevel.kernel, t.level);
    try expectTakenBetween(t.time, before, after);

    // The timestamp can be asked for again.
    const again = try timestamp.getTx(sender, 0);
    try testing.expectEqual(t.level, again.level);
    try testing.expectEqual(ns(t.time), ns(again.time));
}

test "transmit_timestamp_is_of_the_last_packet" {
    try skipUnlessLinux();
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.boundUdp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    try setTimestamping(sender, transmitTimestamping());

    // The timestamps of the first two packets are never read.
    try sendPacket(&f, sender, receiver);
    try sendPacket(&f, sender, receiver);

    const before = now();
    try sendPacket(&f, sender, receiver);

    const t = try timestamp.getTx(sender, 1000);
    try testing.expectEqual(TimestampLevel.kernel, t.level);
    try testing.expect(ns(t.time) >= before);
}

test "transmit_timestamp_option_change" {
    try skipUnlessLinux();
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.boundUdp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    try setTimestamping(sender, transmitTimestamping());

    try sendPacket(&f, sender, receiver);
    try sendPacket(&f, sender, receiver);

    // The kernel keeps numbering the packets, as the numbering stays switched on.
    try setTimestamping(sender, transmitTimestamping() | sys.ext.SOF_TIMESTAMPING_RX_SOFTWARE);

    const before = now();
    try sendPacket(&f, sender, receiver);

    const t = try timestamp.getTx(sender, 1000);
    try testing.expectEqual(TimestampLevel.kernel, t.level);
    try testing.expect(ns(t.time) >= before);
}

test "transmit_timestamp_numbering_reset" {
    try skipUnlessLinux();
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.boundUdp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();

    try setTimestamping(sender, transmitTimestamping());
    try sendPacket(&f, sender, receiver);
    sys.sleepMs(50);

    // The kernel numbers the packets from zero again, the timestamp of the old packet must not be taken for the new.
    try setTimestamping(sender, 0);
    try setTimestamping(sender, transmitTimestamping());
    const before = now();
    try sendPacket(&f, sender, receiver);

    const t = try timestamp.getTx(sender, 1000);
    try testing.expectEqual(TimestampLevel.kernel, t.level);
    try testing.expect(ns(t.time) >= before);
}

test "transmit_timestamp_needs_the_numbering" {
    try skipUnlessLinux();
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.boundUdp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    const x = sys.ext;
    try setTimestamping(sender, x.SOF_TIMESTAMPING_SOFTWARE | x.SOF_TIMESTAMPING_TX_SOFTWARE);
    try sendPacket(&f, sender, receiver);

    try testing.expectError(error.SockOptInvalid, timestamp.getTx(sender, 100));
}

test "timestamping_option_can_be_read_back" {
    try skipUnlessLinux();
    var f = Fixture.init();
    defer f.deinit();
    const sock = f.udp();
    defer sock.destroy();

    try setTimestamping(sock, transmitTimestamping());
    try testing.expectEqual(transmitTimestamping(), try getTimestamping(sock));
}

test "timestamp_level_sets_the_option" {
    try skipUnlessLinux();
    var f = Fixture.init();
    defer f.deinit();
    const sock = f.udp();
    defer sock.destroy();

    // Each level replaces the previous one.
    const x = sys.ext;
    const kernel_flags = transmitTimestamping() | x.SOF_TIMESTAMPING_RX_SOFTWARE | x.SOF_TIMESTAMPING_OPT_TSONLY;
    const hardware_flags = kernel_flags | x.SOF_TIMESTAMPING_RAW_HARDWARE | x.SOF_TIMESTAMPING_RX_HARDWARE | x.SOF_TIMESTAMPING_TX_HARDWARE;
    const cases = [_]struct { level: TimestampLevel, flags: u32 }{
        .{ .level = .hardware, .flags = hardware_flags },
        .{ .level = .kernel, .flags = kernel_flags },
        .{ .level = .user, .flags = 0 },
    };

    for (cases) |c| {
        try timestamp.setLevel(sock, c.level);
        try testing.expectEqual(c.flags, try getTimestamping(sock));
    }
}

test "timestamp_level_kernel" {
    try skipUnlessLinux();
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.boundUdp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    fx.setReceiveTimeout(receiver, 1000);
    try timestamp.setLevel(sender, .kernel);
    try timestamp.setLevel(receiver, .kernel);
    fx.waitForKernelTimestamping();

    var control: fx.ControlBuffer = .{};
    const controllen = try sendAndReceive(&f, sender, receiver, ctrl(&control));

    const rx = try timestamp.getRx(receiver, control.bytes[0..controllen]);
    try testing.expectEqual(TimestampLevel.kernel, rx.level);
    const tx = try timestamp.getTx(sender, 1000);
    try testing.expectEqual(TimestampLevel.kernel, tx.level);
}

/// Makes a control buffer with a message that holds the given timestamps of the kernel; returns its length.
fn makeTimestampControl(control: *fx.ControlBuffer, kernel_time: sys.timespec, hardware_time: sys.timespec) usize {
    const timestamps = [3]sys.timespec{ kernel_time, .{ .sec = 0, .nsec = 0 }, hardware_time };
    const hdr: sys.cmsghdr = .{
        .len = @intCast(timestamp.cmsgSpace(0) + timestamp.SCM_TIMESTAMPING_LEN),
        .level = sys.SOL_SOCKET,
        .type = sys.ext.SCM_TIMESTAMPING,
    };
    @memcpy(control.bytes[0..@sizeOf(sys.cmsghdr)], std.mem.asBytes(&hdr));
    @memcpy(control.bytes[timestamp.cmsgSpace(0)..][0..timestamp.SCM_TIMESTAMPING_LEN], std.mem.asBytes(&timestamps)[0..timestamp.SCM_TIMESTAMPING_LEN]);
    return timestamp.cmsgSpace(timestamp.SCM_TIMESTAMPING_LEN);
}

test "receive_timestamp_level_limit" {
    try skipUnlessLinux();
    var f = Fixture.init();
    defer f.deinit();
    const sock = f.udp();
    defer sock.destroy();

    const kernel_time: sys.timespec = .{ .sec = 100, .nsec = 1 };
    const hardware_time: sys.timespec = .{ .sec = 200, .nsec = 2 };
    const none: sys.timespec = .{ .sec = 0, .nsec = 0 };
    const cases = [_]struct { level: TimestampLevel, kernel: sys.timespec, hardware: sys.timespec, expected: TimestampLevel }{
        .{ .level = .hardware, .kernel = kernel_time, .hardware = hardware_time, .expected = .hardware },
        .{ .level = .kernel, .kernel = kernel_time, .hardware = hardware_time, .expected = .kernel },
        .{ .level = .user, .kernel = kernel_time, .hardware = hardware_time, .expected = .user },
        // The best timestamp is missing.
        .{ .level = .hardware, .kernel = kernel_time, .hardware = none, .expected = .kernel },
        // The only timestamp is above the level.
        .{ .level = .kernel, .kernel = none, .hardware = hardware_time, .expected = .user },
    };

    for (cases) |c| {
        try timestamp.setLevel(sock, c.level);

        var control: fx.ControlBuffer = .{};
        const len = makeTimestampControl(&control, c.kernel, c.hardware);
        const t = try timestamp.getRx(sock, control.bytes[0..len]);
        try testing.expectEqual(c.expected, t.level);
        switch (c.expected) {
            .hardware => try testing.expectEqual(ns(hardware_time), ns(t.time)),
            .kernel => try testing.expectEqual(ns(kernel_time), ns(t.time)),
            .user => {},
        }
    }
}

test "timestamp_level_user" {
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.boundUdp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    fx.setReceiveTimeout(receiver, 1000);

    // The kernel does not provide timestamps after they were switched off.
    if (sys.is_linux) {
        try timestamp.setLevel(sender, .kernel);
        try timestamp.setLevel(receiver, .kernel);
    }
    try timestamp.setLevel(sender, .user);
    try timestamp.setLevel(receiver, .user);
    fx.waitForKernelTimestamping();

    var control: fx.ControlBuffer = .{};
    const controllen = try sendAndReceive(&f, sender, receiver, ctrl(&control));

    const rx = try timestamp.getRx(receiver, control.bytes[0..controllen]);
    try testing.expectEqual(TimestampLevel.user, rx.level);
    const tx = try timestamp.getTx(sender, 1000);
    try testing.expectEqual(TimestampLevel.user, tx.level);
}

test "hardware_timestamping_of_an_invalid_interface" {
    try skipUnlessLinux();
    // A name the kernel cannot have
    try testing.expectError(error.AddrNotAvailable, timestamp.setHwtimestamping("", true));
    try testing.expectError(error.AddrNotAvailable, timestamp.setHwtimestamping("an-interface-name-that-is-too-long", true));

    // Without the privilege to administer the network the kernel refuses before it looks for the interface.
    const result = timestamp.setHwtimestamping("no-such-if0", true);
    if (result) |_| return error.TestExpectedError else |e| {
        try testing.expect(e == error.AddrNotAvailable or e == error.PermissionDenied);
    }
}

test "hardware_timestamping_of_the_loopback_interface" {
    try skipUnlessLinux();
    // The loopback interface has no hardware to take timestamps.
    const result = timestamp.setHwtimestamping("lo", true);
    if (result) |_| return error.TestExpectedError else |e| {
        try testing.expect(e == error.NotSupported or e == error.PermissionDenied);
    }
}

test "hardware_timestamping_is_not_supported" {
    try skipOnLinux();
    try testing.expectError(error.NotSupported, timestamp.setHwtimestamping("lo0", true));
}

test "timestamp_level_is_not_supported" {
    try skipOnLinux();
    var f = Fixture.init();
    defer f.deinit();
    const sock = f.udp();
    defer sock.destroy();

    try testing.expectError(error.NotSupported, timestamp.setLevel(sock, .kernel));
    try testing.expectError(error.NotSupported, timestamp.setLevel(sock, .hardware));
    try timestamp.setLevel(sock, .user);
}
