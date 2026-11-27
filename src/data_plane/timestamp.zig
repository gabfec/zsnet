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

//! Timestamps of sent and received packets (csnet: lib/data_plane/timestamp.c). Only Linux has timestamps of the
//! kernel and of the hardware; elsewhere only `TimestampLevel.user` works (taken in user space with the system clock)
//! and the other levels give `error.NotSupported`.

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const socket = @import("socket.zig");

/// `enum scion_timestamp_level`: the clock a timestamp was taken with. A higher level is closer to the wire.
pub const TimestampLevel = enum(c_int) {
    user = 0,
    kernel = 1,
    hardware = 2,
};

pub const Timestamp = struct {
    level: TimestampLevel,
    /// The time since the epoch of the clock the timestamp was taken with.
    time: sys.timespec,
};

/// What a socket knows about the timestamps (a field of `Socket`).
pub const TimestampState = struct {
    /// The value of the socket option SO_TIMESTAMPING.
    flags: i32 = 0,
    /// The id the kernel gives to the next sent packet.
    next_id: u32 = 0,
    /// The packet that was sent last.
    last_sent: ?LastSent = null,
};

pub const LastSent = struct {
    /// The time taken in user space just before the packet was sent.
    user_time: sys.timespec,
    /// The id the kernel gave to the packet, only if the kernel gives ids to packets.
    id: ?u32 = null,
    /// The timestamps of the kernel once they were read from the error queue: (kernel, hardware).
    kernel: ?[2]sys.timespec = null,
};

const ERROR_QUEUE_CONTROL_LEN = 256;

/// `scion_timestamp_set_level`: sets SO_TIMESTAMPING for the level (Linux), `error.NotSupported` elsewhere for the
/// kernel and hardware levels.
pub fn setLevel(sock: *socket.Socket, level: TimestampLevel) Error!void {
    if (comptime !sys.is_linux) {
        return if (level == .user) {} else error.NotSupported;
    } else {
        const x = sys.ext;
        // The ids of the sent packets let `getTx` match a timestamp to its packet. The kernel does not queue a copy of
        // the sent packet with its timestamp, which is not needed and uses memory until it is read.
        var flags: u32 = 0;
        if (@backingInt(level) >= @backingInt(TimestampLevel.kernel)) {
            flags |= x.SOF_TIMESTAMPING_SOFTWARE | x.SOF_TIMESTAMPING_RX_SOFTWARE | x.SOF_TIMESTAMPING_TX_SOFTWARE |
                x.SOF_TIMESTAMPING_OPT_ID | x.SOF_TIMESTAMPING_OPT_TSONLY;
        }
        if (@backingInt(level) >= @backingInt(TimestampLevel.hardware)) {
            flags |= x.SOF_TIMESTAMPING_RAW_HARDWARE | x.SOF_TIMESTAMPING_RX_HARDWARE | x.SOF_TIMESTAMPING_TX_HARDWARE;
        }
        const value: i32 = @bitCast(flags);
        return sock.setOpt(sys.SOL_SOCKET, x.SO_TIMESTAMPING, std.mem.asBytes(&value));
    }
}

/// The timestamp of a received packet from the control messages of the message it came with: the best timestamp of
/// the kernel that is not above the level of the socket, otherwise the current time with the level `user`.
pub fn getRx(sock: *const socket.Socket, control: []const u8) Error!Timestamp {
    if (comptime sys.is_linux) {
        // The kernel returns the timestamp of the system clock first and the one of the hardware clock last. The one
        // in between is deprecated.
        const level = levelOf(sock.timestamps.flags);
        if (@backingInt(level) > @backingInt(TimestampLevel.user)) {
            if (findKernelTimestamps(control)) |ts| {
                if (selectTimestamp(ts[0], ts[2], level)) |t| return t;
            }
        }
    }
    return .{ .level = .user, .time = sys.realtime() };
}

/// The timestamp of the packet that was sent last; waits up to `timeout_ms` for the kernel timestamp.
/// `error.NoTimestamp` if no packet was sent, `error.SockOptInvalid` if SO_TIMESTAMPING asks for timestamps of sent
/// packets without SOF_TIMESTAMPING_OPT_ID.
pub fn getTx(sock: *socket.Socket, timeout_ms: i32) Error!Timestamp {
    const last = sock.timestamps.last_sent orelse return error.NoTimestamp;

    if (comptime sys.is_linux) {
        const x = sys.ext;
        const flags: u32 = @bitCast(sock.timestamps.flags);

        // Without the numbering, the kernel timestamp cannot be matched to the packet.
        if (flags & (x.SOF_TIMESTAMPING_TX_SOFTWARE | x.SOF_TIMESTAMPING_TX_HARDWARE) != 0 and
            flags & x.SOF_TIMESTAMPING_OPT_ID == 0)
        {
            return error.SockOptInvalid;
        }

        const level = levelOf(sock.timestamps.flags);
        if (@backingInt(level) > @backingInt(TimestampLevel.user) and last.id != null) {
            if (last.kernel == null) try readTransmitTimestamp(sock, timeout_ms);
            if (sock.timestamps.last_sent.?.kernel) |k| {
                if (selectTimestamp(k[0], k[1], level)) |t| return t;
            }
        }
    }

    // The kernel provided no timestamp
    return .{ .level = .user, .time = sock.timestamps.last_sent.?.user_time };
}

/// Called by `Socket.setOpt` after SO_TIMESTAMPING was set: updates the state (and drains the error queue when the
/// numbering of the packets changes).
pub fn flagsChanged(sock: *socket.Socket, flags: i32) void {
    if (comptime sys.is_linux) {
        // The kernel starts numbering the sent packets from zero when the numbering is switched on. Without it, the
        // timestamps of the packets that nobody read are not needed any more, and would be taken for new ones.
        const had_ids = @as(u32, @bitCast(sock.timestamps.flags)) & sys.ext.SOF_TIMESTAMPING_OPT_ID != 0;
        const has_ids = @as(u32, @bitCast(flags)) & sys.ext.SOF_TIMESTAMPING_OPT_ID != 0;
        if (had_ids != has_ids) {
            drainErrorQueue(sock);
            sock.timestamps.next_id = 0;
            if (sock.timestamps.last_sent) |*last| last.id = null;
        }
    }
    sock.timestamps.flags = flags;
}

/// Called by `Socket.sendMsg` before a packet is sent: remembers the user time and the id of the packet.
pub fn recordSent(sock: *socket.Socket, time: sys.timespec) void {
    var id: ?u32 = null;
    if (comptime sys.is_linux) {
        if (hasPacketIds(sock.timestamps.flags)) {
            id = sock.timestamps.next_id;
            sock.timestamps.next_id +%= 1;
        }
    }
    sock.timestamps.last_sent = .{ .user_time = time, .id = id, .kernel = null };
}

/// `scion_set_hwtimestamping`: enables or disables hardware timestamping of a network interface (Linux, needs
/// privileges). `error.PermissionDenied`, `error.NotSupported`, `error.AddrNotAvailable` for an unknown interface.
pub fn setHwtimestamping(ifname: []const u8, enable: bool) Error!void {
    if (comptime !sys.is_linux) return error.NotSupported;
    const x = sys.ext;

    if (ifname.len == 0 or ifname.len >= x.IFNAMSIZ or std.mem.indexOfScalar(u8, ifname, 0) != null) {
        return error.AddrNotAvailable;
    }

    // The driver may change the filter to the closest one it supports.
    var config: x.hwtstamp_config = .{
        .flags = 0,
        .tx_type = if (enable) x.HWTSTAMP_TX_ON else x.HWTSTAMP_TX_OFF,
        .rx_filter = if (enable) x.HWTSTAMP_FILTER_ALL else x.HWTSTAMP_FILTER_NONE,
    };

    var request = std.mem.zeroes(x.ifreq);
    @memcpy(request.name[0..ifname.len], ifname);
    request.ifru.data = &config;

    // Any socket can be used to reach the interface.
    const fd = sys.socketFd(sys.AF_INET, sys.SOCK_DGRAM, 0);
    if (fd == -1) return error.Generic;
    const ret = sys.ioctlFd(fd, x.SIOCSHWTSTAMP, &request);
    const e = sys.errno();
    _ = sys.closeFd(fd);

    if (ret == -1) {
        if (e == sys.ENODEV) return error.AddrNotAvailable;
        if (e == sys.EPERM or e == sys.EACCES) return error.PermissionDenied;
        if (e == sys.EOPNOTSUPP or e == sys.EINVAL or e == sys.ERANGE) return error.NotSupported;
        return error.Generic;
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Control messages

/// A control message of a message (`cmsghdr` and its data).
pub const Cmsg = struct {
    level: i32,
    ty: i32,
    data: []const u8,
};

const CMSG_HDR_LEN = @sizeOf(sys.cmsghdr);

fn cmsgAlign(len: usize) usize {
    const a: usize = @sizeOf(usize);
    return (len + a - 1) & ~(a - 1);
}

/// Iterates over the control messages of a control buffer.
pub const CmsgIterator = struct {
    buf: []const u8,
    offset: usize = 0,

    /// The offset of the message, the space it takes in the buffer (`CMSG_SPACE`) and the message.
    pub const Item = struct { offset: usize, space: usize, msg: Cmsg };

    pub fn next(self: *CmsgIterator) ?Item {
        if (self.offset + CMSG_HDR_LEN > self.buf.len) return null;
        // The header may be unaligned in a byte buffer: copy it
        var hdr: sys.cmsghdr = undefined;
        @memcpy(std.mem.asBytes(&hdr), self.buf[self.offset..][0..CMSG_HDR_LEN]);
        const msg_len: usize = @intCast(hdr.len);
        if (msg_len < CMSG_HDR_LEN) return null;

        const data_start = self.offset + cmsgAlign(CMSG_HDR_LEN);
        const end = @min(self.offset + msg_len, self.buf.len);
        const data = if (data_start <= end) self.buf[data_start..end] else self.buf[end..end];
        const space = cmsgAlign(msg_len);
        const item: Item = .{
            .offset = self.offset,
            .space = space,
            .msg = .{ .level = @intCast(hdr.level), .ty = @intCast(hdr.type), .data = data },
        };
        self.offset += space;
        return item;
    }
};

pub fn cmsgs(buf: []const u8) CmsgIterator {
    return .{ .buf = buf };
}

/// The space of a control message with `data_len` bytes of data in a control buffer (`CMSG_SPACE`).
pub fn cmsgSpace(data_len: usize) usize {
    return cmsgAlign(CMSG_HDR_LEN) + cmsgAlign(data_len);
}

// ---------------------------------------------------------------------------------------------------------------
// Linux: the timestamps of the kernel

/// The size of the `struct scm_timestamping` of the kernel: three timespecs.
pub const SCM_TIMESTAMPING_LEN = 3 * @sizeOf(sys.timespec);

/// A control buffer for receiving a packet with its timestamp (`Socket.recvMsg`, then `getRx`): it fits the control
/// message of the kernel timestamps and has the alignment of a control message header.
pub const RxControlBuffer = struct {
    bytes: [cmsgSpace(SCM_TIMESTAMPING_LEN)]u8 align(@alignOf(sys.cmsghdr)) = undefined,
};

fn readTimespecs(data: []const u8) ?[3]sys.timespec {
    if (data.len < SCM_TIMESTAMPING_LEN) return null;
    var out: [3]sys.timespec = undefined;
    @memcpy(std.mem.asBytes(&out), data[0..SCM_TIMESTAMPING_LEN]);
    return out;
}

/// Finds the timestamps of a packet in the control messages of its message.
fn findKernelTimestamps(control: []const u8) ?[3]sys.timespec {
    var it = cmsgs(control);
    while (it.next()) |item| {
        if (item.msg.level == sys.SOL_SOCKET and item.msg.ty == sys.ext.SCM_TIMESTAMPING) {
            if (readTimespecs(item.msg.data)) |ts| return ts;
        }
    }
    return null;
}

fn isSet(t: sys.timespec) bool {
    return t.sec != 0 or t.nsec != 0;
}

/// The level of the timestamps the kernel is asked for with the flags of the socket option SO_TIMESTAMPING.
fn levelOf(flags: i32) TimestampLevel {
    const x = sys.ext;
    const f: u32 = @bitCast(flags);
    if (f & (x.SOF_TIMESTAMPING_RX_HARDWARE | x.SOF_TIMESTAMPING_TX_HARDWARE) != 0) return .hardware;
    if (f & (x.SOF_TIMESTAMPING_RX_SOFTWARE | x.SOF_TIMESTAMPING_TX_SOFTWARE) != 0) return .kernel;
    return .user;
}

/// Selects the best timestamp the kernel provided that is not above `max_level`.
fn selectTimestamp(kernel: sys.timespec, hardware: sys.timespec, max_level: TimestampLevel) ?Timestamp {
    if (@backingInt(max_level) >= @backingInt(TimestampLevel.hardware) and isSet(hardware)) {
        return .{ .level = .hardware, .time = hardware };
    }
    if (@backingInt(max_level) >= @backingInt(TimestampLevel.kernel) and isSet(kernel)) {
        return .{ .level = .kernel, .time = kernel };
    }
    return null;
}

/// Finds the id of the packet in the control messages of a message from the error queue, if the message is the
/// timestamp of a sent packet.
fn findTransmitId(control: []const u8) ?u32 {
    const x = sys.ext;
    var it = cmsgs(control);
    while (it.next()) |item| {
        const c = item.msg;
        const is_error = (c.level == sys.IPPROTO_IP and c.ty == x.IP_RECVERR) or
            (c.level == sys.IPPROTO_IPV6 and c.ty == x.IPV6_RECVERR);
        if (!is_error or c.data.len < @sizeOf(x.sock_extended_err)) continue;
        var err: x.sock_extended_err = undefined;
        @memcpy(std.mem.asBytes(&err), c.data[0..@sizeOf(x.sock_extended_err)]);
        if (err.ee_origin == x.SO_EE_ORIGIN_TIMESTAMPING and err.ee_info == x.SCM_TSTAMP_SND) return err.ee_data;
    }
    return null;
}

/// The kernel timestamps the sent packets and gives them ids if both are asked for.
fn hasPacketIds(flags: i32) bool {
    const x = sys.ext;
    const f: u32 = @bitCast(flags);
    return f & (x.SOF_TIMESTAMPING_TX_SOFTWARE | x.SOF_TIMESTAMPING_TX_HARDWARE) != 0 and
        f & x.SOF_TIMESTAMPING_OPT_ID != 0;
}

/// Reads the messages of the error queue of the socket, until there is none left or the one of the last sent packet
/// was read. The kernel reports the timestamp of every packet there, also those that nobody asks for.
fn readTransmitTimestamp(sock: *socket.Socket, timeout_ms: i32) Error!void {
    const start = sys.monotonicMs();
    const want_id = (sock.timestamps.last_sent orelse return).id orelse return;

    while (true) {
        const elapsed = sys.monotonicMs() - start;
        const remaining: c_int = @intCast(@max(0, @as(i64, timeout_ms) - elapsed));

        // The error queue is not selected for reading, only for errors.
        var pfd: sys.pollfd = .{ .fd = sock.fd, .events = 0, .revents = 0 };
        const ret = sys.pollFds(@ptrCast(&pfd), 1, remaining);
        if (ret < 0) {
            if (sys.errno() == sys.EINTR) continue;
            return error.Generic;
        }
        // No timestamp in time
        if (ret == 0) return;
        if (pfd.revents & (sys.POLLNVAL | sys.POLLHUP) != 0) return error.RecvFail;

        var control: [ERROR_QUEUE_CONTROL_LEN]u8 align(@alignOf(usize)) = undefined;
        const got = sock.recvErrorQueue(&control, sys.MSG_ERRQUEUE | sys.MSG_DONTWAIT) catch |e| switch (e) {
            error.WouldBlock => {
                // The error is not in the queue, but an error of the socket. Clear it, or poll returns right away
                // again.
                var err: i32 = 0;
                var len: sys.socklen_t = @sizeOf(i32);
                _ = sys.getsockoptFd(sock.fd, sys.SOL_SOCKET, sys.SO_ERROR, &err, &len);
                continue;
            },
            else => return e,
        };
        const ctl = control[0..got[1]];
        const id = findTransmitId(ctl) orelse continue;
        const ts = findKernelTimestamps(ctl) orelse continue;
        // A message with another id is the timestamp of another packet.
        if (id == want_id) {
            if (sock.timestamps.last_sent) |*last| last.kernel = .{ ts[0], ts[2] };
            return;
        }
    }
}

/// Removes the timestamps of sent packets that nobody read from the error queue.
fn drainErrorQueue(sock: *socket.Socket) void {
    var control: [ERROR_QUEUE_CONTROL_LEN]u8 align(@alignOf(usize)) = undefined;
    while (true) {
        _ = sock.recvErrorQueue(&control, sys.MSG_ERRQUEUE | sys.MSG_DONTWAIT) catch return;
    }
}

test {
    _ = @import("timestamp_tests.zig");
}
