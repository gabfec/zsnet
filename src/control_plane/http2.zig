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

//! HTTP/2 over cleartext TCP with prior knowledge (RFC 9113): frames, settings, flow control, one request at a
//! time. Internal to NET (used by `grpc.zig`); the declarations are the suggested split, NET may change them.

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const SocketAddr = @import("../addr.zig").SocketAddr;
const sockaddr = @import("../util/sockaddr.zig");
const hpack = @import("hpack.zig");

const gpa = sys.allocator;

pub const FRAME_HEADER_LEN = 9;

/// What a client sends first (RFC 9113, section 3.4).
pub const PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// The largest frame payload that a peer may send without a SETTINGS_MAX_FRAME_SIZE (RFC 9113, section 4.2). We
/// never change the setting, so a longer frame of the server is a protocol error.
pub const MAX_FRAME_LEN = 16384;

/// The size of the flow control windows before a SETTINGS frame changes them.
const INITIAL_WINDOW = 65535;

/// How long a call may take in total, connecting included.
pub const TIMEOUT_MS = 5000;

/// The largest response body that is accepted.
const MAX_BODY = 4 * 1024 * 1024;

/// The largest header block (the fragments of HEADERS and CONTINUATION frames together).
const MAX_HEADER_BLOCK = 64 * 1024;

pub const FrameType = enum(u8) {
    data = 0,
    headers = 1,
    priority = 2,
    rst_stream = 3,
    settings = 4,
    push_promise = 5,
    ping = 6,
    goaway = 7,
    window_update = 8,
    continuation = 9,
    _,
};

pub const flag_end_stream: u8 = 0x1;
pub const flag_ack: u8 = 0x1;
pub const flag_end_headers: u8 = 0x4;
pub const flag_padded: u8 = 0x8;
pub const flag_priority: u8 = 0x20;

pub const SETTINGS_ENABLE_PUSH: u16 = 0x2;
pub const SETTINGS_INITIAL_WINDOW_SIZE: u16 = 0x4;
pub const SETTINGS_MAX_FRAME_SIZE: u16 = 0x5;

pub const FrameHeader = struct {
    length: u24,
    ty: FrameType,
    flags: u8,
    stream_id: u31,

    pub fn serialize(self: FrameHeader, buf: *[FRAME_HEADER_LEN]u8) void {
        std.mem.writeInt(u24, buf[0..3], self.length, .big);
        buf[3] = @intFromEnum(self.ty);
        buf[4] = self.flags;
        std.mem.writeInt(u32, buf[5..9], self.stream_id, .big);
    }

    /// Reads a header; the reserved bit of the stream id is ignored.
    pub fn deserialize(buf: *const [FRAME_HEADER_LEN]u8) FrameHeader {
        return .{
            .length = std.mem.readInt(u24, buf[0..3], .big),
            .ty = @enumFromInt(buf[3]),
            .flags = buf[4],
            .stream_id = @truncate(std.mem.readInt(u32, buf[5..9], .big)),
        };
    }
};

/// Appends a frame to `out`.
pub fn appendFrame(out: *std.ArrayList(u8), ty: FrameType, flags: u8, stream_id: u31, payload: []const u8) Error!void {
    var h: [FRAME_HEADER_LEN]u8 = undefined;
    (FrameHeader{ .length = @intCast(payload.len), .ty = ty, .flags = flags, .stream_id = stream_id }).serialize(&h);
    try out.appendSlice(gpa, &h);
    try out.appendSlice(gpa, payload);
}

/// A received frame: the payload is valid until the next `readFrame`.
pub const Frame = struct {
    header: FrameHeader,
    payload: []const u8,
};

/// Splits the payload of a DATA or HEADERS frame into the padding and the data (RFC 9113, section 6.1), and skips the
/// priority fields of a HEADERS frame.
fn unpad(frame: Frame, skip_priority: bool) ?[]const u8 {
    var p = frame.payload;
    var pad: usize = 0;
    if (frame.header.flags & flag_padded != 0) {
        if (p.len < 1) return null;
        pad = p[0];
        p = p[1..];
    }
    if (skip_priority and frame.header.flags & flag_priority != 0) {
        if (p.len < 5) return null;
        p = p[5..];
    }
    if (pad > p.len) return null;
    return p[0 .. p.len - pad];
}

// ---------------------------------------------------------------------------------------------------------------
// The connection: a TCP socket with a deadline for everything that is done with it

pub const Connection = struct {
    fd: c_int,
    /// The deadline for all operations, on the monotonic clock in milliseconds.
    deadline_ms: i64,
    /// What was received and not consumed: `rbuf[rstart..]`.
    rbuf: std.ArrayList(u8) = .empty,
    rstart: usize = 0,

    fn remainingMs(deadline_ms: i64) ?c_int {
        const left = deadline_ms - sys.monotonicMs();
        if (left <= 0) return null;
        return @intCast(@min(left, 60_000));
    }

    /// Opens a connection; `error.ControlServiceConnectFail` if that fails or does not succeed before the deadline.
    pub fn connect(addr: SocketAddr, deadline_ms: i64) Error!Connection {
        const raw = sockaddr.toRaw(addr);
        return connectTo(raw.ptr(), raw.len, deadline_ms);
    }

    /// Opens a stream connection to a socket address of any family (also a Unix socket), see `connect`.
    pub fn connectTo(addr: *const sys.sockaddr, addr_len: sys.socklen_t, deadline_ms: i64) Error!Connection {
        const fd = sys.socketFd(addr.family, sys.SOCK_STREAM, 0);
        if (fd < 0) return error.ControlServiceConnectFail;
        errdefer _ = sys.closeFd(fd);

        if (sys.SO_NOSIGPIPE != 0) {
            const one: c_int = 1;
            _ = sys.setsockoptFd(fd, sys.SOL_SOCKET, sys.SO_NOSIGPIPE, &one, @sizeOf(c_int));
        }
        const one: c_int = 1;
        _ = sys.setsockoptFd(fd, sys.IPPROTO_TCP, sys.TCP_NODELAY, &one, @sizeOf(c_int));
        if (sys.setNonblocking(fd, true) != 0) return error.ControlServiceConnectFail;

        if (sys.connectFd(fd, addr, addr_len) != 0) {
            const e = sys.errno();
            if (e != sys.EINPROGRESS and e != sys.EINTR) return error.ControlServiceConnectFail;
            // Wait until the connection is established or has failed
            while (true) {
                const left = remainingMs(deadline_ms) orelse return error.ControlServiceConnectFail;
                var pfd = [1]sys.pollfd{.{ .fd = fd, .events = sys.POLLOUT, .revents = 0 }};
                const r = sys.pollFds(&pfd, 1, left);
                if (r < 0) {
                    if (sys.errno() == sys.EINTR) continue;
                    return error.ControlServiceConnectFail;
                }
                if (r > 0) break;
            }
            var so_error: c_int = 0;
            var len: sys.socklen_t = @sizeOf(c_int);
            if (sys.getsockoptFd(fd, sys.SOL_SOCKET, sys.SO_ERROR, &so_error, &len) != 0 or so_error != 0) {
                return error.ControlServiceConnectFail;
            }
        }
        return .{ .fd = fd, .deadline_ms = deadline_ms };
    }

    pub fn close(self: *Connection) void {
        _ = sys.closeFd(self.fd);
        self.rbuf.deinit(gpa);
        self.* = undefined;
    }

    /// Sends all of `data` (`error.ControlServiceRequestFail` on a failure or at the deadline).
    pub fn writeAll(self: *Connection, data: []const u8) Error!void {
        var rest = data;
        while (rest.len > 0) {
            const n = sys.sendFd(self.fd, rest.ptr, rest.len, sys.MSG_NOSIGNAL);
            if (n < 0) {
                const e = sys.errno();
                if (e == sys.EINTR) continue;
                if (e != sys.EAGAIN and e != sys.EWOULDBLOCK) return error.ControlServiceRequestFail;
                try self.wait(sys.POLLOUT);
                continue;
            }
            rest = rest[@intCast(n)..];
        }
    }

    fn wait(self: *Connection, events: i16) Error!void {
        while (true) {
            const left = remainingMs(self.deadline_ms) orelse return error.ControlServiceRequestFail;
            var pfd = [1]sys.pollfd{.{ .fd = self.fd, .events = events, .revents = 0 }};
            const r = sys.pollFds(&pfd, 1, left);
            if (r < 0) {
                if (sys.errno() == sys.EINTR) continue;
                return error.ControlServiceRequestFail;
            }
            if (r > 0) return;
        }
    }

    /// Reads more bytes into the buffer; `error.ControlServiceRequestFail` if the peer closed the connection.
    fn fill(self: *Connection) Error!void {
        if (self.rstart > 0 and self.rstart * 2 >= self.rbuf.items.len) {
            const rest = self.rbuf.items.len - self.rstart;
            @memmove(self.rbuf.items[0..rest], self.rbuf.items[self.rstart..]);
            self.rbuf.shrinkRetainingCapacity(rest);
            self.rstart = 0;
        }
        try self.rbuf.ensureUnusedCapacity(gpa, 4096);
        while (true) {
            const spare = self.rbuf.unusedCapacitySlice();
            const n = sys.recvFd(self.fd, spare.ptr, spare.len, 0);
            if (n < 0) {
                const e = sys.errno();
                if (e == sys.EINTR) continue;
                if (e != sys.EAGAIN and e != sys.EWOULDBLOCK) return error.ControlServiceRequestFail;
                try self.wait(sys.POLLIN);
                continue;
            }
            if (n == 0) return error.ControlServiceRequestFail;
            self.rbuf.items.len += @intCast(n);
            return;
        }
    }

    /// Reads until the peer closes the connection or `limit` bytes were received, and appends what was received (also
    /// what is buffered already) to `out`. `error.ControlServiceRequestFail` on a failure or at the deadline.
    pub fn readToEnd(self: *Connection, out: *std.ArrayList(u8), limit: usize) Error!void {
        try out.appendSlice(gpa, self.buffered());
        self.rstart = self.rbuf.items.len;
        while (out.items.len < limit) {
            try out.ensureUnusedCapacity(gpa, 4096);
            const spare = out.unusedCapacitySlice();
            const n = sys.recvFd(self.fd, spare.ptr, spare.len, 0);
            if (n < 0) {
                const e = sys.errno();
                if (e == sys.EINTR) continue;
                if (e != sys.EAGAIN and e != sys.EWOULDBLOCK) return error.ControlServiceRequestFail;
                try self.wait(sys.POLLIN);
                continue;
            }
            if (n == 0) return;
            out.items.len += @intCast(n);
        }
    }

    fn buffered(self: *const Connection) []const u8 {
        return self.rbuf.items[self.rstart..];
    }

    /// Reads the next frame. A frame that is longer than `MAX_FRAME_LEN` is an error: the peer does not speak
    /// HTTP/2, or breaks the settings.
    pub fn readFrame(self: *Connection) Error!Frame {
        while (self.buffered().len < FRAME_HEADER_LEN) try self.fill();
        const header = FrameHeader.deserialize(self.buffered()[0..FRAME_HEADER_LEN]);
        if (header.length > MAX_FRAME_LEN) return error.ControlServiceRequestFail;
        const total = FRAME_HEADER_LEN + @as(usize, header.length);
        while (self.buffered().len < total) try self.fill();
        const payload = self.buffered()[FRAME_HEADER_LEN..total];
        self.rstart += total;
        return .{ .header = header, .payload = payload };
    }
};

// ---------------------------------------------------------------------------------------------------------------
// One request

/// The parts of an HTTP/2 response that the gRPC client needs.
pub const Response = struct {
    /// The value of the pseudo header `:status`, null if there was none.
    http_status: ?u16 = null,
    /// The value of the header or trailer `grpc-status`, null if there was none. A value that is not a number is 0
    /// (like in the C library, which reads it with atoi).
    grpc_status: ?i32 = null,
    /// The data of the response with the gRPC framing, allocated with `sys.allocator`.
    body: []u8 = &.{},

    pub fn deinit(self: *Response) void {
        gpa.free(self.body);
        self.body = &.{};
    }
};

pub const Request = struct {
    /// "host:port" for the `:authority` pseudo header.
    authority: []const u8,
    path: []const u8,
    /// The headers after the pseudo headers.
    headers: []const hpack.Header,
    /// The data of the request, sent after the headers.
    body: []const u8,
};

fn parseInt(s: []const u8) i32 {
    const t = std.mem.trim(u8, s, " \t");
    return std.fmt.parseInt(i32, t, 10) catch 0;
}

/// Sends a POST request on a new connection with prior knowledge of HTTP/2 (the preface, the settings and the request
/// in one write) and reads the response to its end. The request has to fit into one frame.
/// Everything that goes wrong is `error.ControlServiceRequestFail`.
pub fn post(conn: *Connection, request: Request) Error!Response {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);

    // The preface and our settings: no server push. All other settings keep their defaults, which means that the
    // flow control windows are 65535 bytes, which are renewed with WINDOW_UPDATE frames while the response is read.
    try out.appendSlice(gpa, PREFACE);
    var settings: [6]u8 = undefined;
    std.mem.writeInt(u16, settings[0..2], SETTINGS_ENABLE_PUSH, .big);
    std.mem.writeInt(u32, settings[2..6], 0, .big);
    try appendFrame(&out, .settings, 0, 0, &settings);

    var block: std.ArrayList(u8) = .empty;
    defer block.deinit(gpa);
    try hpack.encodeHeader(&block, ":method", "POST");
    try hpack.encodeHeader(&block, ":scheme", "http");
    try hpack.encodeHeader(&block, ":authority", request.authority);
    try hpack.encodeHeader(&block, ":path", request.path);
    for (request.headers) |h| try hpack.encodeHeader(&block, h.name, h.value);
    if (block.items.len > MAX_FRAME_LEN or request.body.len > MAX_FRAME_LEN) return error.ControlServiceRequestFail;
    try appendFrame(&out, .headers, flag_end_headers, 1, block.items);
    try appendFrame(&out, .data, flag_end_stream, 1, request.body);
    try conn.writeAll(out.items);

    return readResponse(conn);
}

fn readResponse(conn: *Connection) Error!Response {
    var decoder = hpack.Decoder.init(hpack.DEFAULT_TABLE_SIZE);
    defer decoder.deinit();
    var response: Response = .{};
    var body: std.ArrayList(u8) = .empty;
    errdefer body.deinit(gpa);
    var header_block: std.ArrayList(u8) = .empty;
    defer header_block.deinit(gpa);

    // A header block is being received (it ends with a frame that has END_HEADERS); whether the stream ends with it.
    var in_headers = false;
    var end_after_headers = false;
    // The bytes of DATA frames that were not yet given back to the server with WINDOW_UPDATE frames.
    var consumed: usize = 0;

    while (true) {
        const frame = try conn.readFrame();
        const h = frame.header;

        if (in_headers and h.ty != .continuation) return error.ControlServiceRequestFail;

        switch (h.ty) {
            .settings => {
                if (h.stream_id != 0) return error.ControlServiceRequestFail;
                if (h.flags & flag_ack != 0) {
                    if (frame.payload.len != 0) return error.ControlServiceRequestFail;
                    continue;
                }
                if (frame.payload.len % 6 != 0) return error.ControlServiceRequestFail;
                // The peer's settings (the size of its header table, the window and the frame size it accepts) do
                // not matter for a request that is sent in one small frame, without a dynamic table.
                var ack: std.ArrayList(u8) = .empty;
                defer ack.deinit(gpa);
                try appendFrame(&ack, .settings, flag_ack, 0, &.{});
                try conn.writeAll(ack.items);
            },
            .ping => {
                if (h.stream_id != 0 or frame.payload.len != 8) return error.ControlServiceRequestFail;
                if (h.flags & flag_ack != 0) continue;
                var pong: std.ArrayList(u8) = .empty;
                defer pong.deinit(gpa);
                try appendFrame(&pong, .ping, flag_ack, 0, frame.payload);
                try conn.writeAll(pong.items);
            },
            .window_update, .priority => {},
            .goaway => return error.ControlServiceRequestFail,
            .rst_stream => return error.ControlServiceRequestFail,
            .push_promise => return error.ControlServiceRequestFail,
            .headers, .continuation => {
                if (h.stream_id != 1) return error.ControlServiceRequestFail;
                if (h.ty == .headers) {
                    if (in_headers) return error.ControlServiceRequestFail;
                    header_block.clearRetainingCapacity();
                    end_after_headers = h.flags & flag_end_stream != 0;
                    const fragment = unpad(frame, true) orelse return error.ControlServiceRequestFail;
                    try header_block.appendSlice(gpa, fragment);
                } else {
                    if (!in_headers) return error.ControlServiceRequestFail;
                    try header_block.appendSlice(gpa, frame.payload);
                }
                if (header_block.items.len > MAX_HEADER_BLOCK) return error.ControlServiceRequestFail;
                if (h.flags & flag_end_headers == 0) {
                    in_headers = true;
                    continue;
                }
                in_headers = false;
                var it = decoder.decode(header_block.items);
                while (it.next() catch |e| switch (e) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.ControlServiceRequestFail,
                }) |field| {
                    if (std.mem.eql(u8, field.name, ":status")) {
                        response.http_status = std.fmt.parseInt(u16, field.value, 10) catch null;
                    } else if (std.mem.eql(u8, field.name, "grpc-status")) {
                        response.grpc_status = parseInt(field.value);
                    }
                }
                if (end_after_headers) break;
            },
            .data => {
                if (h.stream_id != 1) return error.ControlServiceRequestFail;
                const data = unpad(frame, false) orelse return error.ControlServiceRequestFail;
                if (body.items.len + data.len > MAX_BODY) return error.ControlServiceRequestFail;
                try body.appendSlice(gpa, data);
                consumed += frame.payload.len;
                if (h.flags & flag_end_stream != 0) break;
                if (consumed >= INITIAL_WINDOW / 2) {
                    // Give the capacity back to the connection and to the stream
                    var wu: std.ArrayList(u8) = .empty;
                    defer wu.deinit(gpa);
                    var inc: [4]u8 = undefined;
                    std.mem.writeInt(u32, &inc, @intCast(consumed), .big);
                    try appendFrame(&wu, .window_update, 0, 0, &inc);
                    try appendFrame(&wu, .window_update, 0, 1, &inc);
                    try conn.writeAll(wu.items);
                    consumed = 0;
                }
            },
            // Frames of other types are ignored (RFC 9113, section 4.1)
            _ => {},
        }
    }

    response.body = try body.toOwnedSlice(gpa);
    return response;
}

test "http2: frame headers" {
    var buf: [FRAME_HEADER_LEN]u8 = undefined;
    const h: FrameHeader = .{ .length = 0x010203, .ty = .headers, .flags = 0x24, .stream_id = 0x7fffffff };
    h.serialize(&buf);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 1, 0x24, 0x7f, 0xff, 0xff, 0xff }, &buf);
    const d = FrameHeader.deserialize(&buf);
    try std.testing.expectEqual(h, d);
    // the reserved bit is ignored
    buf[5] = 0xff;
    try std.testing.expectEqual(@as(u31, 0x7fffffff), FrameHeader.deserialize(&buf).stream_id);
    // unknown types are kept
    buf[3] = 0x55;
    try std.testing.expectEqual(@as(u8, 0x55), @intFromEnum(FrameHeader.deserialize(&buf).ty));
}

test "http2: padding and priority are removed" {
    const padded: Frame = .{
        .header = .{ .length = 7, .ty = .data, .flags = flag_padded, .stream_id = 1 },
        .payload = &.{ 2, 'a', 'b', 'c', 0, 0 },
    };
    try std.testing.expectEqualStrings("abc", unpad(padded, false).?);
    const too_much: Frame = .{
        .header = .{ .length = 3, .ty = .data, .flags = flag_padded, .stream_id = 1 },
        .payload = &.{ 3, 'a', 'b' },
    };
    try std.testing.expectEqual(@as(?[]const u8, null), unpad(too_much, false));
    const prio: Frame = .{
        .header = .{ .length = 7, .ty = .headers, .flags = flag_priority | flag_padded, .stream_id = 1 },
        .payload = &.{ 1, 0, 0, 0, 0, 16, 'x', 0 },
    };
    try std.testing.expectEqualStrings("x", unpad(prio, true).?);
    const short: Frame = .{
        .header = .{ .length = 2, .ty = .headers, .flags = flag_priority, .stream_id = 1 },
        .payload = &.{ 0, 0 },
    };
    try std.testing.expectEqual(@as(?[]const u8, null), unpad(short, true));
}

test "http2: append frame" {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try appendFrame(&out, .ping, flag_ack, 0, &.{ 1, 2, 3, 4, 5, 6, 7, 8 });
    try std.testing.expectEqual(@as(usize, 17), out.items.len);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 8, 6, 1, 0, 0, 0, 0 }, out.items[0..9]);
}
