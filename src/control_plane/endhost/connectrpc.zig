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

//! A client of unary ConnectRPC calls over HTTP/1.1 (csnet: lib/control_plane/endhost/connectrpc.c), see
//! https://connectrpc.com/docs/protocol. A call connects a blocking socket whose sends and receives time out, and
//! the host is looked up with `sys.lookupHost`.

const std = @import("std");
const sys = @import("../../sys.zig");
const Error = @import("../../error.zig").Error;

const gpa = sys.allocator;

const HTTP_PORT = 80;
const MAX_HOST_LEN = 255;
/// The time after which a send or a receive on the socket of a call fails, and so does the call.
pub const TIMEOUT_SECONDS = 10;
const MAX_RESPONSE_SIZE = 16 * 1024 * 1024;

/// A server of unary ConnectRPC calls.
pub const Server = struct {
    /// The TCP address, or the address of a Unix socket.
    addr: sys.HostAddr,
    /// The value of the Host header, allocated with `sys.allocator`.
    host: []u8,
    /// Prepended to the path of each procedure, without a trailing slash, allocated with `sys.allocator`.
    path_prefix: []u8,

    /// Sets up a server from a URL of the form `http://<host>[:<port>][/<prefix>]` or `unix:<path>`. The host is an
    /// IPv4 address, an IPv6 address in brackets, or a name, and the URL has no user information, query or fragment, and
    /// no spaces or control characters. `error.NotSupported` for an https URL,
    /// `error.AddrInvalid` for another invalid URL, and `error.ControlServiceConnectFail` if the name has no address or
    /// cannot be looked up.
    pub fn init(url: []const u8) Error!Server {
        if (std.mem.startsWith(u8, url, "https://")) return error.NotSupported;

        if (std.mem.startsWith(u8, url, "unix:")) {
            const addr = try unixAddress(url["unix:".len..]);
            const host = try gpa.dupe(u8, "localhost");
            errdefer gpa.free(host);
            return .{ .addr = addr, .host = host, .path_prefix = try gpa.dupe(u8, "") };
        }

        if (!std.mem.startsWith(u8, url, "http://")) return error.AddrInvalid;
        const authority_and_path = url["http://".len..];
        const slash = std.mem.indexOfScalar(u8, authority_and_path, '/');
        const authority = authority_and_path[0 .. slash orelse authority_and_path.len];
        if (!isValidUrlPart(authority, true) or (slash != null and !isValidUrlPart(authority_and_path[slash.?..], false))) {
            return error.AddrInvalid;
        }
        const addr = try parseAddress(authority, true, HTTP_PORT);
        const host = try gpa.dupe(u8, authority);
        errdefer gpa.free(host);

        // The prefix of the paths, without a trailing slash
        const prefix = if (slash) |s| authority_and_path[s..] else "";
        return .{ .addr = addr, .host = host, .path_prefix = try gpa.dupe(u8, std.mem.trimEnd(u8, prefix, "/")) };
    }

    pub fn deinit(self: *Server) void {
        gpa.free(self.host);
        gpa.free(self.path_prefix);
        self.* = undefined;
    }

    /// Calls a procedure, for example "/scion.endhost.v1.UnderlayService/ListUnderlays", with a request message. On
    /// success, returns the message of the response, allocated with `sys.allocator`.
    pub fn call(self: *const Server, procedure: []const u8, request: []const u8) Error![]u8 {
        var header: std.ArrayList(u8) = .empty;
        defer header.deinit(gpa);
        var len_buf: [20]u8 = undefined;
        const len_text = std.fmt.bufPrint(&len_buf, "{d}", .{request.len}) catch unreachable;
        for ([_][]const u8{
            "POST ",                            self.path_prefix,                    procedure,
            " HTTP/1.1\r\nHost: ",              self.host,                           "\r\nContent-Type: application/proto\r\nContent-Length: ",
            len_text,                           "\r\nConnect-Protocol-Version: 1\r\n", "Connection: close\r\n\r\n",
        }) |part| try header.appendSlice(gpa, part);

        const fd = self.connect() orelse return error.ControlServiceConnectFail;
        defer _ = sys.closeFd(fd);
        try sendAll(fd, header.items);
        try sendAll(fd, request);

        // Read until the server closes the connection
        var response: std.ArrayList(u8) = .empty;
        defer response.deinit(gpa);
        try receiveAll(fd, &response);
        if (response.items.len == 0) return error.ControlServiceRequestFail;

        // The message moves to the start of the buffer
        const body = try parseResponse(response.items);
        const body_len = body.len;
        std.mem.copyForwards(u8, response.items[0..body_len], body);
        response.shrinkRetainingCapacity(body_len);
        return response.toOwnedSlice(gpa);
    }

    // Connects to the server, and returns the socket, or null
    fn connect(self: *const Server) ?c_int {
        const fd = sys.socketFd(self.addr.family(), sys.SOCK_STREAM, 0);
        if (fd < 0) return null;

        const timeout: sys.timeval = .{ .sec = TIMEOUT_SECONDS, .usec = 0 };
        _ = sys.setsockoptFd(fd, sys.SOL_SOCKET, sys.SO_RCVTIMEO, &timeout, @sizeOf(sys.timeval));
        _ = sys.setsockoptFd(fd, sys.SOL_SOCKET, sys.SO_SNDTIMEO, &timeout, @sizeOf(sys.timeval));
        if (sys.SO_NOSIGPIPE != 0) {
            const one: c_int = 1;
            _ = sys.setsockoptFd(fd, sys.SOL_SOCKET, sys.SO_NOSIGPIPE, &one, @sizeOf(c_int));
        }

        if (sys.connectFd(fd, self.addr.ptr(), self.addr.len) == 0) return fd;
        _ = sys.closeFd(fd);
        return null;
    }
};

// Sends all of `data` on the socket of a call. `error.ControlServiceRequestFail` on a failure, or after the timeout of
// the socket.
fn sendAll(fd: c_int, data: []const u8) Error!void {
    var rest = data;
    while (rest.len > 0) {
        const sent = sys.sendFd(fd, rest.ptr, rest.len, sys.MSG_NOSIGNAL);
        if (sent < 0 and sys.errno() == sys.EINTR) continue;
        if (sent <= 0) return error.ControlServiceRequestFail;
        rest = rest[@intCast(sent)..];
    }
}

// Receives until the server closes the connection, and appends what was received to `out`.
// `error.ControlServiceRequestFail` on a failure, or after the timeout of the socket.
fn receiveAll(fd: c_int, out: *std.ArrayList(u8)) Error!void {
    while (true) {
        if (out.items.len >= MAX_RESPONSE_SIZE) return error.ControlServiceResponseInvalid;
        try out.ensureUnusedCapacity(gpa, @min(MAX_RESPONSE_SIZE - out.items.len, 4096));
        const spare = out.unusedCapacitySlice();
        const received = sys.recvFd(fd, spare.ptr, @min(spare.len, MAX_RESPONSE_SIZE - out.items.len), 0);
        if (received < 0 and sys.errno() == sys.EINTR) continue;
        if (received < 0) return error.ControlServiceRequestFail;
        if (received == 0) return;
        out.items.len += @intCast(received);
    }
}

// Whether a part of an http URL can be sent as it is, in the request line or the Host header: the library does not
// support a query, a fragment or user information, and the characters of a URL are visible and not spaces
fn isValidUrlPart(part: []const u8, authority: bool) bool {
    for (part) |c| {
        if (c <= ' ' or c == 0x7f or c == '?' or c == '#' or (authority and c == '@')) return false;
    }
    return true;
}

// The error of a failed lookup: a name that cannot be looked up now is not invalid, as it might resolve later
fn lookupError(numeric_host: bool) Error {
    return if (numeric_host) error.AddrInvalid else error.ControlServiceConnectFail;
}

// The address of a Unix socket, `error.NotSupported` where there are none
fn unixAddress(path: []const u8) Error!sys.HostAddr {
    if (comptime !sys.has_unix_sockets) {
        return error.NotSupported;
    } else {
        var addr: sys.HostAddr = .{ .storage = std.mem.zeroes(sys.sockaddr_storage), .len = @sizeOf(sys.sockaddr_un) };
        const un: *sys.sockaddr_un = @ptrCast(&addr.storage);
        un.* = .{ .family = @intCast(sys.AF_UNIX), .path = @splat(0) };
        if (path.len == 0 or path.len >= un.path.len) return error.AddrInvalid;
        @memcpy(un.path[0..path.len], path);
        return addr;
    }
}

// Parses a port of 1 to 5 digits, from 1 to 65535
fn parsePort(text: []const u8) ?u16 {
    if (text.len == 0 or text.len > "65535".len) return null;
    var value: u32 = 0;
    for (text) |c| {
        if (c < '0' or c > '9') return null;
        value = value * 10 + (c - '0');
    }
    if (value == 0 or value > std.math.maxInt(u16)) return null;
    return @intCast(value);
}

/// Parses an address of the form `<host>:<port>`, where the host is an IPv4 address or an IPv6 address in brackets,
/// and the port has 1 to 5 digits, from 1 to 65535. If names are allowed, the host may also be a name, and the port
/// may be left out to use a default port. `error.AddrInvalid` if the address is invalid, and
/// `error.ControlServiceConnectFail` if the name has no address or cannot be looked up.
pub fn parseAddress(str: []const u8, allow_names: bool, default_port: u16) Error!sys.HostAddr {
    // The host is either an IPv6 address in brackets, or ends at the colon before the port
    var host = str;
    var port: ?[]const u8 = null;
    const bracketed = str.len > 0 and str[0] == '[';
    if (bracketed) {
        const end = std.mem.indexOfScalar(u8, str, ']') orelse return error.AddrInvalid;
        host = str[1..end];
        const rest = str[end + 1 ..];
        if (rest.len > 0) {
            if (rest[0] != ':') return error.AddrInvalid;
            port = rest[1..];
        }
    } else if (std.mem.indexOfScalar(u8, str, ':')) |colon| {
        // An IPv6 address without brackets has several colons, and is not valid, as its port is ambiguous
        host = str[0..colon];
        port = str[colon + 1 ..];
    }

    var port_value: u16 = default_port;
    if (port) |p| {
        port_value = parsePort(p) orelse return error.AddrInvalid;
    } else if (!allow_names) return error.AddrInvalid;
    if (host.len == 0 or host.len > MAX_HOST_LEN) return error.AddrInvalid;

    var host_z: [MAX_HOST_LEN + 1]u8 = undefined;
    @memcpy(host_z[0..host.len], host);
    host_z[host.len] = 0;
    // A host in brackets is an IPv6 address, and a host that is not a name is an IPv4 address
    const numeric_host = bracketed or !allow_names;
    const family = if (bracketed) sys.AF_INET6 else if (allow_names) sys.AF_UNSPEC else sys.AF_INET;
    var addrs: std.ArrayList(sys.HostAddr) = .empty;
    defer addrs.deinit(gpa);
    if (try sys.lookupHost(host_z[0..host.len :0], port_value, family, numeric_host, &addrs) != null) {
        return lookupError(numeric_host);
    }
    if (addrs.items.len == 0) return error.AddrInvalid;
    return addrs.items[0];
}

// Finds a string in a buffer
fn find(buf: []const u8, str: []const u8) ?usize {
    return std.mem.indexOf(u8, buf, str);
}

// Skips the spaces before a number and parses its digits of a base, like strtoull: null if there are no digits
fn parseNumber(text: []const u8, base: u8, end: *usize) ?u64 {
    var i: usize = 0;
    while (i < text.len and (text[i] == ' ' or text[i] == '\t')) i += 1;
    const start = i;
    var value: u64 = 0;
    while (i < text.len) : (i += 1) {
        const digit = std.fmt.charToDigit(text[i], base) catch break;
        value = value *% base +% digit;
    }
    if (i == start) return null;
    end.* = i;
    return value;
}

// Decodes a body with the chunked transfer coding in place, see RFC 9112, section 7.1
fn decodeChunked(body: []u8) Error![]u8 {
    var read: usize = 0;
    var write: usize = 0;
    while (true) {
        var size_end: usize = undefined;
        const chunk_size = parseNumber(body[read..], 16, &size_end) orelse return error.ControlServiceResponseInvalid;
        const line_end = find(body[read + size_end ..], "\r\n") orelse return error.ControlServiceResponseInvalid;
        read += size_end + line_end + 2;
        if (chunk_size == 0) break;
        if (chunk_size > body.len - read or body.len - read - chunk_size < 2) return error.ControlServiceResponseInvalid;
        const size: usize = @intCast(chunk_size);
        if (!std.mem.eql(u8, body[read + size ..][0..2], "\r\n")) return error.ControlServiceResponseInvalid;
        std.mem.copyForwards(u8, body[write..][0..size], body[read..][0..size]);
        write += size;
        read += size + 2;
    }
    return body[0..write];
}

// Finds the body of an HTTP response with the status code 200, see RFC 9112
fn parseResponse(response: []u8) Error![]u8 {
    const headers_end = find(response, "\r\n\r\n") orelse return error.ControlServiceResponseInvalid;
    if (response.len < "HTTP/1.1 200".len or !std.mem.startsWith(u8, response, "HTTP/1.")) {
        return error.ControlServiceResponseInvalid;
    }

    // ConnectRPC answers a failed call with another status code and a JSON body that describes the error
    if (!std.mem.eql(u8, response["HTTP/1.1 ".len..][0..3], "200")) return error.ControlServiceError;

    var chunked = false;
    var content_length: ?u64 = null;
    var line_start = find(response, "\r\n").? + 2;
    while (line_start < headers_end) {
        const line_end = line_start + find(response[line_start .. headers_end + 2], "\r\n").?;
        const line = response[line_start..line_end];
        const content_length_name = "content-length:";
        const transfer_encoding_name = "transfer-encoding:";
        if (line.len > content_length_name.len and std.ascii.startsWithIgnoreCase(line, content_length_name)) {
            const value = line[content_length_name.len..];
            // Without digits, the value is 0 and has to be empty
            var end: usize = 0;
            content_length = parseNumber(value, 10, &end) orelse 0;
            if (std.mem.trim(u8, value[end..], " \t").len != 0) return error.ControlServiceResponseInvalid;
        } else if (line.len > transfer_encoding_name.len and std.ascii.startsWithIgnoreCase(line, transfer_encoding_name)) {
            const value = line[transfer_encoding_name.len..];
            var i: usize = 0;
            while (i + "chunked".len <= value.len) : (i += 1) {
                if (std.ascii.startsWithIgnoreCase(value[i..], "chunked")) chunked = true;
            }
        }
        line_start = line_end + 2;
    }

    const body = response[headers_end + 4 ..];
    if (chunked) return decodeChunked(body);
    if (content_length) |len| {
        if (len > body.len) return error.ControlServiceResponseInvalid;
        return body[0..@intCast(len)];
    }
    return body;
}

test {
    _ = @import("connectrpc_tests.zig");
}
