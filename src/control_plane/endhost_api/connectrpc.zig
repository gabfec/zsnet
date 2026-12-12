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

//! A client of unary ConnectRPC calls over HTTP/1.1 (csnet: lib/control_plane/endhost_api/connectrpc.c), see
//! https://connectrpc.com/docs/protocol. A call connects a blocking socket whose sends and receives time out, and
//! the host is looked up with `sys.lookupHost`.

const std = @import("std");
const sys = @import("../../sys.zig");
const Error = @import("../../error.zig").Error;
const tls = @import("tls.zig");

const gpa = sys.allocator;

const HTTP_PORT = 80;
const HTTPS_PORT = 443;
const MAX_HOST_LEN = 255;
/// The time after which a send or a receive on the socket of a call fails, and so does the call.
pub const TIMEOUT_SECONDS = 10;
const INITIAL_RESPONSE_SIZE = 4096;
const MAX_RESPONSE_SIZE = 16 * 1024 * 1024;

/// A server of unary ConnectRPC calls.
pub const Server = struct {
    /// The TCP addresses of the host, which a call tries in order, allocated with `sys.allocator`.
    addrs: []sys.HostAddr,
    /// The value of the Host header, allocated with `sys.allocator`.
    host: []u8,
    /// Prepended to the path of each procedure, without a trailing slash, allocated with `sys.allocator`.
    path_prefix: []u8,
    /// The TLS configuration of an https URL, or null.
    tls: ?*tls.Config = null,
    /// The name or IP address that the certificate of an https server is verified for, allocated with
    /// `sys.allocator`, or null.
    tls_name: ?[]u8 = null,

    /// Sets up a server from a URL of the form `http://<host>[:<port>][/<prefix>]` or
    /// `https://<host>[:<port>][/<prefix>]`. The host is an IPv4 address, an IPv6 address in brackets, or a name, and
    /// the URL has no user information, query or fragment, and no spaces or control characters. A name
    /// is looked up once for all its addresses. The calls to an https server use TLS 1.2 or 1.3, and verify the
    /// certificate of the server for its host with the CA certificates of the PEM file `ca_file`, or of the system if
    /// it is null, see `tls.Config.create`; the file is not used for other URLs. `error.AddrInvalid` for an invalid URL,
    /// `error.ControlServiceConnectFail` if the name has no address or cannot be looked up, `error.FileNotFound` if the
    /// CA certificates cannot be read, and `error.TlsSetupFail` if they are invalid.
    pub fn init(url: []const u8, ca_file: ?[]const u8) Error!Server {
        const is_https = std.mem.startsWith(u8, url, "https://");

        if (!is_https and !std.mem.startsWith(u8, url, "http://")) return error.AddrInvalid;
        const authority_and_path = url[if (is_https) "https://".len else "http://".len ..];
        const slash = std.mem.indexOfScalar(u8, authority_and_path, '/');
        const authority = authority_and_path[0 .. slash orelse authority_and_path.len];
        if (!isValidUrlPart(authority, true) or (slash != null and !isValidUrlPart(authority_and_path[slash.?..], false))) {
            return error.AddrInvalid;
        }
        var addr_list = try lookup(authority, true, if (is_https) HTTPS_PORT else HTTP_PORT);
        errdefer addr_list.deinit(gpa);
        const addrs = try addr_list.toOwnedSlice(gpa);
        errdefer gpa.free(addrs);
        const host = try gpa.dupe(u8, authority);
        errdefer gpa.free(host);

        // The certificate of an https server is verified for the host of the URL, an IP address without its brackets
        // or a name
        var tls_name: ?[]u8 = null;
        errdefer if (tls_name) |n| gpa.free(n);
        var tls_config: ?*tls.Config = null;
        errdefer if (tls_config) |c| c.destroy();
        if (is_https) {
            const name = if (authority[0] == '[')
                authority[1..std.mem.indexOfScalar(u8, authority, ']').?]
            else
                authority[0 .. std.mem.indexOfScalar(u8, authority, ':') orelse authority.len];
            tls_name = try gpa.dupe(u8, name);
            tls_config = try tls.Config.create(ca_file);
        }

        // The prefix of the paths, without a trailing slash
        const prefix = if (slash) |s| authority_and_path[s..] else "";
        return .{
            .addrs = addrs,
            .host = host,
            .path_prefix = try gpa.dupe(u8, std.mem.trimEnd(u8, prefix, "/")),
            .tls = tls_config,
            .tls_name = tls_name,
        };
    }

    pub fn deinit(self: *Server) void {
        if (self.tls) |c| c.destroy();
        if (self.tls_name) |n| gpa.free(n);
        gpa.free(self.addrs);
        gpa.free(self.host);
        gpa.free(self.path_prefix);
        self.* = undefined;
    }

    /// Calls a procedure, for example "/scion.endhost.v1.UnderlayService/ListUnderlays", with a request message, at the
    /// first address of the server that accepts the connection. On success, returns the message of the response,
    /// allocated with `sys.allocator`. `error.ControlServiceConnectFail` if no address accepts the connection, or if the
    /// TLS handshake with an https server fails, for example as its certificate cannot be verified.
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
        var transport: Transport = .{ .fd = fd };
        if (self.tls) |config| transport.session = try tls.Session.create(config, fd, self.tls_name.?);
        defer if (transport.session) |session| session.destroy();
        try transport.writeAll(header.items);
        try transport.writeAll(request);

        return receiveResponse(&transport);
    }

    // Connects to the first address of the server that accepts the connection, and returns the socket, or null
    fn connect(self: *const Server) ?c_int {
        for (self.addrs) |*addr| {
            const fd = sys.socketFd(addr.family(), sys.SOCK_STREAM, 0);
            if (fd < 0) continue;

            const timeout: sys.timeval = .{ .sec = TIMEOUT_SECONDS, .usec = 0 };
            _ = sys.setsockoptFd(fd, sys.SOL_SOCKET, sys.SO_RCVTIMEO, &timeout, @sizeOf(sys.timeval));
            _ = sys.setsockoptFd(fd, sys.SOL_SOCKET, sys.SO_SNDTIMEO, &timeout, @sizeOf(sys.timeval));
            if (sys.SO_NOSIGPIPE != 0) {
                const one: c_int = 1;
                _ = sys.setsockoptFd(fd, sys.SOL_SOCKET, sys.SO_NOSIGPIPE, &one, @sizeOf(c_int));
            }

            if (sys.connectFd(fd, addr.ptr(), addr.len) == 0) return fd;
            _ = sys.closeFd(fd);
        }
        return null;
    }
};

// The connection of a call, over TLS if it has a session
const Transport = struct {
    fd: c_int,
    session: ?*tls.Session = null,

    fn writeAll(self: *Transport, data: []const u8) Error!void {
        if (self.session) |session| return session.writeAll(data);
        var rest = data;
        while (rest.len > 0) {
            const sent = sys.sendFd(self.fd, rest.ptr, rest.len, sys.MSG_NOSIGNAL);
            if (sent < 0 and sys.errno() == sys.EINTR) continue;
            if (sent <= 0) return error.ControlServiceRequestFail;
            rest = rest[@intCast(sent)..];
        }
    }

    // Receives some bytes into `buf`, which is not empty: their number, 0 once the server has closed the connection.
    // `error.ControlServiceRequestFail` on a failure, or after the timeout of the socket.
    fn read(self: *Transport, buf: []u8) Error!tls.Received {
        if (self.session) |session| return session.read(buf);
        while (true) {
            const received = sys.recvFd(self.fd, buf.ptr, buf.len, 0);
            if (received < 0 and sys.errno() == sys.EINTR) continue;
            if (received < 0) return error.ControlServiceRequestFail;
            return .{ .len = @intCast(received) };
        }
    }
};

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
    var addrs = try lookup(str, allow_names, default_port);
    defer addrs.deinit(gpa);
    return addrs.items[0];
}

// Looks up the addresses of `<host>[:<port>]`, see `parseAddress`: at least one, allocated with `sys.allocator`
fn lookup(str: []const u8, allow_names: bool, default_port: u16) Error!std.ArrayList(sys.HostAddr) {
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
    errdefer addrs.deinit(gpa);
    if (try sys.lookupHost(host_z[0..host.len :0], port_value, family, numeric_host, &addrs) != null) {
        return lookupError(numeric_host);
    }
    if (addrs.items.len == 0) return error.AddrInvalid;
    return addrs;
}

// Finds a string in a buffer
fn find(buf: []const u8, str: []const u8) ?usize {
    return std.mem.indexOf(u8, buf, str);
}

// What `strtoull` of the C library parses: the number at the start of `text`, after whitespace, with a sign, and in base
// 16 with a "0x" prefix, or ULLONG_MAX if it overflows. `end` is the length that it parsed, 0 without digits.
const Number = struct { value: u64, end: usize };

fn strtoull(text: []const u8, base: u8) Number {
    var i: usize = 0;
    while (i < text.len and std.mem.indexOfScalar(u8, " \t\n\x0b\x0c\r", text[i]) != null) i += 1;
    const negative = i < text.len and text[i] == '-';
    if (i < text.len and (text[i] == '+' or text[i] == '-')) i += 1;
    // A "0x" prefix without a hexadecimal digit after it is the number 0
    if (base == 16 and i + 2 < text.len and text[i] == '0' and (text[i + 1] | 0x20) == 'x' and
        std.ascii.isHex(text[i + 2]))
    {
        i += 2;
    }
    const digits_start = i;
    var value: u64 = 0;
    var overflow = false;
    while (i < text.len) : (i += 1) {
        const digit = std.fmt.charToDigit(text[i], base) catch break;
        const shifted = @mulWithOverflow(value, base);
        const added = @addWithOverflow(shifted[0], digit);
        if (shifted[1] != 0 or added[1] != 0) overflow = true;
        value = added[0];
    }
    if (i == digits_start) return .{ .value = 0, .end = 0 };
    if (overflow) return .{ .value = std.math.maxInt(u64), .end = i };
    return .{ .value = if (negative) 0 -% value else value, .end = i };
}

// Walks the chunks of a body with the chunked transfer coding, see RFC 9112, section 7.1, and decodes them in place if
// `decode` is set. Returns the length of the decoded body once the last chunk and the trailer section are complete, or
// null if more of the body is needed.
fn walkChunks(body: []u8, decode: bool) Error!?usize {
    var read: usize = 0;
    var write: usize = 0;
    while (true) {
        const size = strtoull(body[read..], 16);
        const size_end = read + size.end;
        const line_end = size_end + (find(body[size_end..], "\r\n") orelse return null);
        if (size.end == 0) return error.ControlServiceResponseInvalid;
        read = line_end + 2;
        if (size.value == 0) {
            // The trailer section ends with an empty line
            const trailer = body[read..];
            if (!std.mem.startsWith(u8, trailer, "\r\n") and find(trailer, "\r\n\r\n") == null) return null;
            break;
        }
        const left = body.len - read;
        if (size.value > left or left - size.value < 2) return null;
        const chunk_size: usize = @intCast(size.value);
        if (!std.mem.eql(u8, body[read + chunk_size ..][0..2], "\r\n")) return error.ControlServiceResponseInvalid;
        if (decode) std.mem.copyForwards(u8, body[write..][0..chunk_size], body[read..][0..chunk_size]);
        write += chunk_size;
        read += chunk_size + 2;
    }
    return write;
}

// The body of a response, in its buffer
const Body = struct { start: usize, len: usize };

// Finds the body of an HTTP response with the status code 200, see RFC 9112, in what has been received of it. Returns
// the body once the response is complete, which it is at its Content-Length or last chunk, or else when the server
// closes the connection, or null if more of it is needed.
fn parseResponse(response: []u8, closed: bool) Error!?Body {
    const headers_end = find(response, "\r\n\r\n") orelse {
        if (!closed) return null;
        return if (response.len == 0) error.ControlServiceRequestFail else error.ControlServiceResponseInvalid;
    };
    if (response.len < "HTTP/1.1 200".len or !std.mem.startsWith(u8, response, "HTTP/1.")) {
        return error.ControlServiceResponseInvalid;
    }

    // ConnectRPC answers a failed call with another status code and a JSON body that describes the error
    if (!std.mem.eql(u8, response["HTTP/1.1 ".len..][0..3], "200")) return error.ControlServiceError;

    var chunked = false;
    var has_content_length = false;
    var content_length: u64 = 0;
    var line = find(response, "\r\n").? + 2;
    while (line < headers_end) {
        const line_end = line + find(response[line .. headers_end + 2], "\r\n").?;
        const content_length_name = "content-length:";
        const transfer_encoding_name = "transfer-encoding:";
        if (line_end - line > content_length_name.len and
            std.ascii.startsWithIgnoreCase(response[line..], content_length_name))
        {
            const value_start = line + content_length_name.len;
            const number = strtoull(response[value_start..], 10);
            content_length = number.value;
            has_content_length = true;
            var number_end = value_start + number.end;
            while (number_end < line_end and (response[number_end] == ' ' or response[number_end] == '\t')) number_end += 1;
            if (number_end != line_end) return error.ControlServiceResponseInvalid;
        } else if (line_end - line > transfer_encoding_name.len and
            std.ascii.startsWithIgnoreCase(response[line..], transfer_encoding_name))
        {
            if (std.ascii.findIgnoreCase(response[line + transfer_encoding_name.len .. line_end], "chunked") != null) {
                chunked = true;
            }
        }
        line = line_end + 2;
    }

    const start = headers_end + 4;
    const body = response[start..];
    if (chunked) {
        // The chunks are decoded once they are all there
        if (try walkChunks(body, false) == null) {
            return if (closed) error.ControlServiceResponseInvalid else null;
        }
        return .{ .start = start, .len = (try walkChunks(body, true)).? };
    }
    if (has_content_length) {
        if (content_length > body.len) return if (closed) error.ControlServiceResponseInvalid else null;
        return .{ .start = start, .len = @intCast(content_length) };
    }
    if (!closed) return null;
    return .{ .start = start, .len = body.len };
}

// Receives a response until it is complete, which a server that keeps the connection open does not tell otherwise, and
// returns its body, allocated with `sys.allocator`
fn receiveResponse(transport: *Transport) Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(gpa);
    while (true) {
        // The buffer of csnet keeps a byte for a terminating 0
        const room = MAX_RESPONSE_SIZE - 1 - buf.items.len;
        if (room == 0) return error.ControlServiceResponseInvalid;
        try buf.ensureUnusedCapacity(gpa, @min(room, INITIAL_RESPONSE_SIZE));
        const spare = buf.unusedCapacitySlice();
        const received = try transport.read(spare[0..@min(spare.len, room)]);
        buf.items.len += received.len;
        // A body that ends with the connection is not complete without close_notify over TLS
        const body = try parseResponse(buf.items, received.len == 0 and !received.truncated) orelse {
            if (received.truncated) return error.ControlServiceResponseInvalid;
            continue;
        };
        // The message moves to the start of the buffer
        std.mem.copyForwards(u8, buf.items[0..body.len], buf.items[body.start..][0..body.len]);
        buf.shrinkRetainingCapacity(body.len);
        return buf.toOwnedSlice(gpa);
    }
}

test {
    _ = @import("connectrpc_tests.zig");
}
