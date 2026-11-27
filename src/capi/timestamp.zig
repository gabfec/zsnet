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

//! C API: timestamps. Owner: SOCKET.
//!
//! Exports (include/scion/scion_timestamp.h): scion_timestamp_set_level, scion_timestamp_get_rx,
//! scion_timestamp_get_tx, scion_set_hwtimestamping

const std = @import("std");
const sys = @import("../sys.zig");
const errors = @import("../error.zig");
const types = @import("types.zig");
const Socket = @import("../data_plane/socket.zig").Socket;
const timestamp = @import("../data_plane/timestamp.zig");

fn fill(out: *types.ScionTimestamp, t: timestamp.Timestamp) void {
    out.level = @intCast(@backingInt(t.level));
    out.time = t.time;
}

export fn scion_timestamp_set_level(scion_sock: *Socket, level: c_int) callconv(.c) c_int {
    const l: timestamp.TimestampLevel = switch (level) {
        0 => .user,
        1 => .kernel,
        // Every higher level asks for the best the platform provides.
        else => .hardware,
    };
    return errors.toCode(timestamp.setLevel(scion_sock, l));
}

export fn scion_timestamp_get_rx(scion_sock: *Socket, msg: *const sys.msghdr, ts: *types.ScionTimestamp) callconv(.c) c_int {
    const control: []const u8 = if (msg.control) |c| @as([*]const u8, @ptrCast(c))[0..@intCast(msg.controllen)] else &.{};
    const t = timestamp.getRx(scion_sock, control) catch |e| return errors.code(e);
    fill(ts, t);
    return 0;
}

export fn scion_timestamp_get_tx(scion_sock: *Socket, ts: *types.ScionTimestamp, timeout_ms: c_int) callconv(.c) c_int {
    const t = timestamp.getTx(scion_sock, timeout_ms) catch |e| return errors.code(e);
    fill(ts, t);
    return 0;
}

export fn scion_set_hwtimestamping(ifname: [*:0]const u8, enable: bool) callconv(.c) c_int {
    return errors.toCode(timestamp.setHwtimestamping(std.mem.span(ifname), enable));
}

// ---------------------------------------------------------------------------------------------------------------
// Tests: the C functions of the timestamps (csnet: test_timestamp.c calls them like this)

const testing = std.testing;
const fx = @import("../data_plane/socket_fixture.zig");

test "ffi_timestamp_levels_and_the_user_time" {
    var f = fx.Fixture.init();
    defer f.deinit();
    const sender = f.boundUdp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    fx.setReceiveTimeout(receiver, 1000);

    // The default is the time in user space
    var ts: types.ScionTimestamp = undefined;
    try testing.expectEqual(errors.code(error.NoTimestamp), scion_timestamp_get_tx(sender, &ts, 0));
    const to = fx.boundAddress(receiver);
    try testing.expectEqual(1, try fx.sendTo(sender, "x", to, f.ia()));
    try testing.expectEqual(0, scion_timestamp_get_tx(sender, &ts, 100));
    try testing.expectEqual(0, ts.level);
    try testing.expect(ts.time.sec > 0);

    var buf: [8]u8 = undefined;
    var iov = [_]sys.iovec{.{ .base = &buf, .len = buf.len }};
    _ = try receiver.recvMsg(&iov, null, 0, null);
    var raw_msg = std.mem.zeroes(sys.msghdr);
    try testing.expectEqual(0, scion_timestamp_get_rx(receiver, &raw_msg, &ts));
    try testing.expectEqual(0, ts.level);

    // The kernel levels need Linux
    if (sys.is_linux) {
        try testing.expectEqual(0, scion_timestamp_set_level(sender, 1));
        try testing.expectEqual(0, scion_timestamp_set_level(sender, 2));
        try testing.expectEqual(0, scion_timestamp_set_level(sender, 0));
    } else {
        try testing.expectEqual(errors.code(error.NotSupported), scion_timestamp_set_level(sender, 1));
        try testing.expectEqual(errors.code(error.NotSupported), scion_timestamp_set_level(sender, 2));
        try testing.expectEqual(0, scion_timestamp_set_level(sender, 0));
    }
}

test "ffi_set_hwtimestamping_of_an_invalid_interface" {
    if (!sys.is_linux) {
        try testing.expectEqual(errors.code(error.NotSupported), scion_set_hwtimestamping("lo0", true));
        return;
    }
    try testing.expectEqual(errors.code(error.AddrNotAvailable), scion_set_hwtimestamping("", true));
    try testing.expectEqual(errors.code(error.AddrNotAvailable), scion_set_hwtimestamping("an-interface-name-that-is-too-long", true));
}
