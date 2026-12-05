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

//! A fake control service for the tests (host only, never part of the library): a gRPC server over cleartext HTTP/2
//! that runs in a forked child process (the tests are single threaded) on the loopback and answers every request with
//! a fixed reply. The requests it received are sent back to the test through a pipe.

const std = @import("std");
const sys = @import("../sys.zig");
const addr_mod = @import("../addr.zig");
const SocketAddr = addr_mod.SocketAddr;
const sockaddr = @import("../util/sockaddr.zig");
const hpack = @import("hpack.zig");
const http2 = @import("http2.zig");
const huffman = @import("huffman.zig");

const gpa = std.testing.allocator;

extern "c" fn fork() c_int;
extern "c" fn pipe(fds: *[2]c_int) c_int;
extern "c" fn listen(fd: c_int, backlog: c_int) c_int;
extern "c" fn accept(fd: c_int, addr: ?*anyopaque, len: ?*anyopaque) c_int;
extern "c" fn waitpid(pid: c_int, status: ?*c_int, options: c_int) c_int;
extern "c" fn _exit(code: c_int) noreturn;
extern "c" fn read(fd: c_int, buf: [*]u8, len: usize) isize;
extern "c" fn write(fd: c_int, buf: [*]const u8, len: usize) isize;

pub const Mode = enum {
    /// Speak gRPC and answer with the reply.
    grpc,
    /// Accept the connection and close it.
    close_at_once,
    /// Send plain text that is not HTTP/2, then close.
    garbage,
    /// Read an HTTP/1.1 request (the request is reported in `path`), send `raw` as the response, close.
    http,
};

pub const Reply = struct {
    mode: Mode = .grpc,
    /// The `grpc-status` of the trailers; no `grpc-status` if null.
    status: ?i32 = 0,
    /// The message without the gRPC framing.
    message: []const u8 = &.{},
    /// The compression flag of the framing (the message is then expected to be compressed by the caller).
    compressed: bool = false,
    /// Code the strings of the headers with the Huffman code and use the dynamic table of the client for the trailers.
    huffman: bool = false,
    /// Put the `grpc-status` in the first HEADERS frame (with END_STREAM), like a "trailers only" response.
    trailers_only: bool = false,
    /// The whole response of the mode `http`.
    raw: []const u8 = &.{},
    /// Send the HEADERS in two frames (the second one is a CONTINUATION) and the message in several DATA frames with
    /// padding.
    fragmented: bool = false,
    /// The path that the request must have, else the answer is the status UNIMPLEMENTED without a message.
    expect_path: ?[]const u8 = null,
    /// The message that the request must have, else the answer is the status INVALID_ARGUMENT without a message.
    expect_request: ?[]const u8 = null,
    /// Compress the message with gzip (a stored DEFLATE block) and set the compression flag.
    gzip: bool = false,
};

const GRPC_INVALID_ARGUMENT = 3;
const GRPC_UNIMPLEMENTED = 12;

pub const Captured = struct {
    path: []u8,
    /// The message of the request without the gRPC framing.
    message: []u8,
};

pub const Server = struct {
    addr: SocketAddr,
    pid: c_int,
    pipe_read: c_int,

    /// Starts a server that handles `connections` connections one after the other.
    pub fn start(reply: Reply, connections: usize) !Server {
        return startWith(&.{reply}, connections);
    }

    /// Starts a server that answers one connection with each reply, in order (csnet's mock control service).
    pub fn startEach(replies: []const Reply) !Server {
        return startWith(replies, replies.len);
    }

    fn startWith(replies: []const Reply, connections: usize) !Server {
        const listener = try listenOnLoopback();
        var fds: [2]c_int = undefined;
        if (pipe(&fds) != 0) return error.TestUnexpectedResult;
        const pid = fork();
        if (pid < 0) return error.TestUnexpectedResult;
        if (pid == 0) {
            _ = sys.closeFd(fds[0]);
            serve(listener.fd, replies, connections, fds[1]);
        }
        _ = sys.closeFd(listener.fd);
        _ = sys.closeFd(fds[1]);
        return .{ .addr = listener.addr, .pid = pid, .pipe_read = fds[0] };
    }

    /// Waits for the server to finish and returns the requests that it received. Free them with `freeCaptured`.
    pub fn finish(self: *Server) ![]Captured {
        var list: std.ArrayList(Captured) = .empty;
        errdefer freeCaptured(list.toOwnedSlice(gpa) catch &.{});
        while (true) {
            var len_buf: [4]u8 = undefined;
            if (!readPipe(self.pipe_read, &len_buf)) break;
            const path = try gpa.alloc(u8, std.mem.readInt(u32, &len_buf, .big));
            errdefer gpa.free(path);
            if (!readPipe(self.pipe_read, path)) return error.TestUnexpectedResult;
            if (!readPipe(self.pipe_read, &len_buf)) return error.TestUnexpectedResult;
            const message = try gpa.alloc(u8, std.mem.readInt(u32, &len_buf, .big));
            errdefer gpa.free(message);
            if (!readPipe(self.pipe_read, message)) return error.TestUnexpectedResult;
            try list.append(gpa, .{ .path = path, .message = message });
        }
        _ = sys.closeFd(self.pipe_read);
        var status: c_int = 0;
        _ = waitpid(self.pid, &status, 0);
        if (status != 0) return error.TestServerFailed;
        return list.toOwnedSlice(gpa);
    }
};

pub fn freeCaptured(captured: []Captured) void {
    for (captured) |c| {
        gpa.free(c.path);
        gpa.free(c.message);
    }
    gpa.free(captured);
}

fn readPipe(fd: c_int, buf: []u8) bool {
    var got: usize = 0;
    while (got < buf.len) {
        const n = read(fd, buf[got..].ptr, buf.len - got);
        if (n <= 0) return false;
        got += @intCast(n);
    }
    return true;
}

const Listener = struct { fd: c_int, addr: SocketAddr };

fn listenOnLoopback() !Listener {
    const fd = sys.socketFd(sys.AF_INET, sys.SOCK_STREAM, 0);
    if (fd < 0) return error.TestUnexpectedResult;
    const loopback: SocketAddr = .{ .ip = .{ .v4 = .{ 127, 0, 0, 1 } }, .port = 0 };
    const raw = sockaddr.toRaw(loopback);
    if (sys.bindFd(fd, raw.ptr(), raw.len) != 0) return error.TestUnexpectedResult;
    if (listen(fd, 8) != 0) return error.TestUnexpectedResult;
    var bound: sys.sockaddr_storage = undefined;
    var len: sys.socklen_t = @sizeOf(sys.sockaddr_storage);
    if (sys.getsocknameFd(fd, @ptrCast(&bound), &len) != 0) return error.TestUnexpectedResult;
    return .{ .fd = fd, .addr = try sockaddr.fromRaw(@ptrCast(&bound), len) };
}

/// An address on the loopback where nothing listens.
pub fn closedPort() !SocketAddr {
    const l = try listenOnLoopback();
    _ = sys.closeFd(l.fd);
    return l.addr;
}

// ---------------------------------------------------------------------------------------------------------------
// The child process

fn die(code: c_int) noreturn {
    _exit(code);
}

fn waitFor(fd: c_int, events: i16) void {
    var pfd = [1]sys.pollfd{.{ .fd = fd, .events = events, .revents = 0 }};
    while (true) {
        const r = sys.pollFds(&pfd, 1, 5000);
        if (r < 0 and sys.errno() == sys.EINTR) continue;
        if (r <= 0) die(2);
        return;
    }
}

fn sendAll(fd: c_int, data: []const u8) void {
    var rest = data;
    while (rest.len > 0) {
        const n = sys.sendFd(fd, rest.ptr, rest.len, sys.MSG_NOSIGNAL);
        if (n <= 0) die(4);
        rest = rest[@intCast(n)..];
    }
}

fn recvExact(fd: c_int, buf: []u8) void {
    var got: usize = 0;
    while (got < buf.len) {
        waitFor(fd, sys.POLLIN);
        const n = sys.recvFd(fd, buf[got..].ptr, buf.len - got, 0);
        if (n <= 0) die(5);
        got += @intCast(n);
    }
}

fn serve(listener: c_int, replies: []const Reply, connections: usize, report_fd: c_int) noreturn {
    for (0..connections) |i| {
        const reply = replies[if (replies.len == 1) 0 else i];
        waitFor(listener, sys.POLLIN);
        const fd = accept(listener, null, null);
        if (fd < 0) die(3);
        // Nothing listens any more after the last connection, so that a further one fails at once
        if (i + 1 == connections) _ = sys.closeFd(listener);
        switch (reply.mode) {
            .close_at_once => {},
            .garbage => sendAll(fd, "this is not http/2, it is some plain text of a server"),
            .grpc => handle(fd, reply, report_fd),
            .http => handleHttp(fd, reply, report_fd),
        }
        _ = sys.closeFd(fd);
    }
    die(0);
}

fn putString(out: *std.ArrayList(u8), s: []const u8, huff: bool) void {
    var coded: std.ArrayList(u8) = .empty;
    defer coded.deinit(gpa);
    var bytes = s;
    if (huff) {
        huffman.encode(s, &coded, gpa) catch die(6);
        bytes = coded.items;
    }
    // Strings that are shorter than 127 bytes: one byte for the length
    if (bytes.len > 126) die(6);
    out.append(gpa, (if (huff) @as(u8, 0x80) else 0) | @as(u8, @intCast(bytes.len))) catch die(6);
    out.appendSlice(gpa, bytes) catch die(6);
}

/// A literal header field with incremental indexing and a new name.
fn putIndexed(out: *std.ArrayList(u8), name: []const u8, value: []const u8, huff: bool) void {
    out.append(gpa, 0x40) catch die(6);
    putString(out, name, huff);
    putString(out, value, huff);
}

fn frame(out: *std.ArrayList(u8), ty: http2.FrameType, flags: u8, stream: u31, payload: []const u8) void {
    http2.appendFrame(out, ty, flags, stream, payload) catch die(6);
}

fn readFrame(fd: c_int, payload: *std.ArrayList(u8)) http2.FrameHeader {
    var h: [http2.FRAME_HEADER_LEN]u8 = undefined;
    recvExact(fd, &h);
    const header = http2.FrameHeader.deserialize(&h);
    payload.resize(gpa, header.length) catch die(6);
    recvExact(fd, payload.items);
    return header;
}

fn report(fd: c_int, path: []const u8, message: []const u8) void {
    var len: [4]u8 = undefined;
    std.mem.writeInt(u32, &len, @intCast(path.len), .big);
    _ = write(fd, &len, 4);
    _ = write(fd, path.ptr, path.len);
    std.mem.writeInt(u32, &len, @intCast(message.len), .big);
    _ = write(fd, &len, 4);
    _ = write(fd, message.ptr, message.len);
}

fn handle(fd: c_int, reply: Reply, report_fd: c_int) void {
    var preface: [http2.PREFACE.len]u8 = undefined;
    recvExact(fd, &preface);
    if (!std.mem.eql(u8, &preface, http2.PREFACE)) die(7);

    var out: std.ArrayList(u8) = .empty;
    frame(&out, .settings, 0, 0, &.{});
    sendAll(fd, out.items);
    out.clearRetainingCapacity();

    var decoder = hpack.Decoder.init(hpack.DEFAULT_TABLE_SIZE);
    var payload: std.ArrayList(u8) = .empty;
    var request: std.ArrayList(u8) = .empty;
    var path: std.ArrayList(u8) = .empty;
    var seen_headers = false;

    while (true) {
        const h = readFrame(fd, &payload);
        switch (h.ty) {
            .settings => if (h.flags & http2.flag_ack == 0) {
                frame(&out, .settings, http2.flag_ack, 0, &.{});
                sendAll(fd, out.items);
                out.clearRetainingCapacity();
            },
            .headers => {
                var it = decoder.decode(payload.items);
                var method = false;
                var trailers = false;
                while (it.next() catch die(8)) |field| {
                    if (std.mem.eql(u8, field.name, ":method") and std.mem.eql(u8, field.value, "POST")) method = true;
                    if (std.mem.eql(u8, field.name, ":path")) path.appendSlice(gpa, field.value) catch die(6);
                    if (std.mem.eql(u8, field.name, "te") and std.mem.eql(u8, field.value, "trailers")) trailers = true;
                }
                if (!method or !trailers) die(9);
                seen_headers = true;
            },
            .data => {
                request.appendSlice(gpa, payload.items) catch die(6);
                if (h.flags & http2.flag_end_stream != 0) break;
            },
            else => {},
        }
    }
    if (!seen_headers or request.items.len < 5) die(10);
    report(report_fd, path.items, request.items[5..]);

    // The answer to a request that is not the expected one
    var answer = reply;
    const path_ok = if (reply.expect_path) |expected| std.mem.eql(u8, expected, path.items) else true;
    const request_ok = if (reply.expect_request) |expected| std.mem.eql(u8, expected, request.items[5..]) else true;
    if (!path_ok) {
        answer = .{ .status = GRPC_UNIMPLEMENTED };
    } else if (!request_ok) {
        answer = .{ .status = GRPC_INVALID_ARGUMENT };
    }
    if (answer.gzip) {
        answer.message = gzipStored(answer.message);
        answer.compressed = true;
    }
    respond(fd, answer);
    // The client closes the connection when it has the response. Read what it sends meanwhile (the acknowledgements):
    // closing a socket with unread data resets the connection, and the client could lose the end of the response.
    var buf: [256]u8 = undefined;
    while (true) {
        var pfd = [1]sys.pollfd{.{ .fd = fd, .events = sys.POLLIN, .revents = 0 }};
        if (sys.pollFds(&pfd, 1, 2000) <= 0) break;
        if (sys.recvFd(fd, &buf, buf.len, 0) <= 0) break;
    }
}

fn handleHttp(fd: c_int, reply: Reply, report_fd: c_int) void {
    var request: std.ArrayList(u8) = .empty;
    var buf: [256]u8 = undefined;
    while (std.mem.indexOf(u8, request.items, "\r\n\r\n") == null) {
        waitFor(fd, sys.POLLIN);
        const n = sys.recvFd(fd, &buf, buf.len, 0);
        if (n <= 0) break;
        request.appendSlice(gpa, buf[0..@intCast(n)]) catch die(6);
    }
    report(report_fd, request.items, "");
    sendAll(fd, reply.raw);
}

// A gzip file with one stored DEFLATE block (RFC 1951, 1952)
fn gzipStored(message: []const u8) []const u8 {
    var out: std.ArrayList(u8) = .empty;
    out.appendSlice(gpa, &.{ 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3 }) catch die(6);
    const len: u16 = @intCast(message.len);
    out.appendSlice(gpa, &.{ 1, @truncate(len), @truncate(len >> 8), @truncate(~len), @truncate(~len >> 8) }) catch die(6);
    out.appendSlice(gpa, message) catch die(6);
    var trailer: [8]u8 = undefined;
    std.mem.writeInt(u32, trailer[0..4], std.hash.Crc32.hash(message), .little);
    std.mem.writeInt(u32, trailer[4..8], @intCast(message.len), .little);
    out.appendSlice(gpa, &trailer) catch die(6);
    return out.items;
}

fn respond(fd: c_int, reply: Reply) void {
    var out: std.ArrayList(u8) = .empty;
    var block: std.ArrayList(u8) = .empty;

    var status_buf: [12]u8 = undefined;
    const status_text = if (reply.status) |s| std.fmt.bufPrint(&status_buf, "{d}", .{s}) catch die(6) else "";

    // the response headers
    block.append(gpa, 0x88) catch die(6); // :status 200
    putIndexed(&block, "content-type", "application/grpc", reply.huffman);
    if (reply.trailers_only) {
        if (reply.status != null) putIndexed(&block, "grpc-status", status_text, reply.huffman);
        frame(&out, .headers, http2.flag_end_headers | http2.flag_end_stream, 1, block.items);
        sendAll(fd, out.items);
        return;
    }
    if (reply.fragmented) {
        const half = block.items.len / 2;
        frame(&out, .headers, 0, 1, block.items[0..half]);
        frame(&out, .continuation, http2.flag_end_headers, 1, block.items[half..]);
    } else {
        frame(&out, .headers, http2.flag_end_headers, 1, block.items);
    }
    // A PING to which the client has to answer, and a SETTINGS change
    frame(&out, .ping, 0, 0, "pingpong");
    sendAll(fd, out.items);
    out.clearRetainingCapacity();

    // the message with its framing, in frames of at most 16 KB, as far as the window of the client allows
    var framed: std.ArrayList(u8) = .empty;
    framed.append(gpa, if (reply.compressed) 1 else 0) catch die(6);
    var len: [4]u8 = undefined;
    std.mem.writeInt(u32, &len, @intCast(reply.message.len), .big);
    framed.appendSlice(gpa, &len) catch die(6);
    framed.appendSlice(gpa, reply.message) catch die(6);

    var window: usize = 65535;
    var payload: std.ArrayList(u8) = .empty;
    var sent: usize = 0;
    while (sent < framed.items.len) {
        const chunk_len = @min(framed.items.len - sent, if (reply.fragmented) @as(usize, 1000) else @as(usize, http2.MAX_FRAME_LEN));
        while (window < chunk_len) {
            // Wait for the client to give capacity back
            const h = readFrame(fd, &payload);
            if (h.ty == .window_update and h.stream_id == 1) {
                window += std.mem.readInt(u32, payload.items[0..4], .big);
            }
        }
        const chunk = framed.items[sent..][0..chunk_len];
        if (reply.fragmented) {
            // padded: the length of the padding, the data, the padding
            var padded: std.ArrayList(u8) = .empty;
            padded.append(gpa, 3) catch die(6);
            padded.appendSlice(gpa, chunk) catch die(6);
            padded.appendSlice(gpa, &.{ 0, 0, 0 }) catch die(6);
            frame(&out, .data, http2.flag_padded, 1, padded.items);
            window -|= chunk_len + 4;
        } else {
            frame(&out, .data, 0, 1, chunk);
            window -|= chunk_len;
        }
        sendAll(fd, out.items);
        out.clearRetainingCapacity();
        sent += chunk_len;
    }

    // the trailers
    block.clearRetainingCapacity();
    if (reply.huffman) block.append(gpa, 0xbe) catch die(6); // the content-type that was indexed
    if (reply.status != null) putIndexed(&block, "grpc-status", status_text, reply.huffman);
    frame(&out, .headers, http2.flag_end_headers | http2.flag_end_stream, 1, block.items);
    sendAll(fd, out.items);
}
