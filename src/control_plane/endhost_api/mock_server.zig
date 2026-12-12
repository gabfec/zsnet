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

//! A mock endhost API for the tests (host only, csnet: tests/unit/control_plane/endhost_api/mock_server.c): a server in a
//! forked child process that answers one connection with each reply, in order, on the loopback interface.

const std = @import("std");
const sys = @import("../../sys.zig");
const SocketAddr = @import("../../addr.zig").SocketAddr;
const sockaddr = @import("../../util/sockaddr.zig");
const pb = @import("../protobuf.zig");
const Ia = @import("../../ia.zig").Ia;
const mock_tls = @import("mock_tls.zig");

/// The directory of the test data of TLS (tests/testdata/tls, a copy of csnet's, shared with the QUIC tests), relative
/// to the working directory of the tests.
pub const TLS_DIR = "tls";

const allocator = std.testing.allocator;

extern "c" fn fork() c_int;
extern "c" fn listen(fd: c_int, backlog: c_int) c_int;
extern "c" fn accept(fd: c_int, addr: ?*anyopaque, len: ?*anyopaque) c_int;
extern "c" fn waitpid(pid: c_int, status: ?*c_int, options: c_int) c_int;
extern "c" fn _exit(code: c_int) noreturn;

/// The answer of the mock server to one connection.
pub const Reply = struct {
    /// The path of the request, the server answers 400 to another one.
    path: []const u8,
    /// The protobuf message of the request, null for any, else the server answers 400 to another one.
    request: ?[]const u8 = null,
    /// The HTTP response, null to close the connection without an answer.
    response: ?[]const u8 = null,
    /// Whether the server keeps the connection open after the response, until the client closes it.
    keep_open: bool = false,
    /// With TLS, whether the client rejects the certificate of the server, so that the handshake fails.
    rejected: bool = false,
    /// With TLS, whether the server closes the connection without close_notify.
    no_close_notify: bool = false,
};

pub const MockServer = struct {
    pid: c_int,
    url_buf: [128]u8 = undefined,
    url_len: usize = 0,
    /// The port on the loopback interface.
    port: u16 = 0,

    pub fn url(self: *const MockServer) []const u8 {
        return self.url_buf[0..self.url_len];
    }

    /// Starts a mock server on a free port of the loopback interface, http://127.0.0.1:<port>/api.
    pub fn start(replies: []const Reply) !MockServer {
        return startWith(replies, null);
    }

    /// Starts a mock server over TLS on a free port of the loopback interface, https://localhost:<port>/api, which
    /// presents a certificate of the test data, server.pem (localhost and 127.0.0.1) or wrong_name.pem, with server.key.
    pub fn startTls(replies: []const Reply, cert_name: []const u8) !MockServer {
        return startWith(replies, cert_name);
    }

    fn startWith(replies: []const Reply, cert_name: ?[]const u8) !MockServer {
        var server: MockServer = .{ .pid = 0 };
        const listen_fd = sys.socketFd(sys.AF_INET, sys.SOCK_STREAM, 0);
        if (listen_fd < 0) return error.TestUnexpectedResult;
        const loopback = sockaddr.toRaw(.{ .ip = .{ .v4 = .{ 127, 0, 0, 1 } }, .port = 0 });
        if (sys.bindFd(listen_fd, loopback.ptr(), loopback.len) != 0) return error.TestUnexpectedResult;
        var bound: sys.sockaddr_storage = undefined;
        var len: sys.socklen_t = @sizeOf(sys.sockaddr_storage);
        if (sys.getsocknameFd(listen_fd, @ptrCast(&bound), &len) != 0) return error.TestUnexpectedResult;
        const addr = try sockaddr.fromRaw(@ptrCast(&bound), len);
        server.port = addr.port;
        const scheme_host = if (cert_name != null) "https://localhost" else "http://127.0.0.1";
        server.url_len = (try std.fmt.bufPrint(&server.url_buf, "{s}:{d}/api", .{ scheme_host, addr.port })).len;
        if (listen(listen_fd, @intCast(replies.len)) != 0) return error.TestUnexpectedResult;

        server.pid = fork();
        if (server.pid < 0) return error.TestUnexpectedResult;
        if (server.pid == 0) serve(listen_fd, replies, cert_name);
        _ = sys.closeFd(listen_fd);
        return server;
    }

    /// Waits until the mock server has answered all the connections, and fails if it did not answer them all, or if a
    /// request was not the expected one.
    pub fn stop(self: *MockServer) !void {
        var status: c_int = 0;
        if (waitpid(self.pid, &status, 0) != self.pid) return error.TestUnexpectedResult;
        // Exited with 0
        if (status != 0) return error.TestMockServerFailed;
    }
};

// A connection of the child process, over TLS if it has a TLS connection
const Conn = struct {
    fd: c_int,
    tls: ?*mock_tls.Conn = null,

    fn recv(self: *Conn, buf: []u8) isize {
        if (self.tls) |t| return t.recv(buf);
        if (!waitFor(self.fd, 10_000)) return -1;
        return sys.recvFd(self.fd, buf.ptr, buf.len, 0);
    }

    fn send(self: *Conn, data: []const u8) bool {
        if (self.tls) |t| return t.send(data);
        var rest = data;
        while (rest.len > 0) {
            const n = sys.sendFd(self.fd, rest.ptr, rest.len, sys.MSG_NOSIGNAL);
            if (n <= 0) return false;
            rest = rest[@intCast(n)..];
        }
        return true;
    }
};

// The child process: answers the connections with the replies, and exits with 0 if all the requests were expected. A
// test that does not make all the requests fails after 10 s instead of waiting forever.
fn serve(listen_fd: c_int, replies: []const Reply, cert_name: ?[]const u8) noreturn {
    var identity: ?mock_tls.Identity = null;
    if (cert_name) |name| {
        var path_buf: [256]u8 = undefined;
        const cert_path = std.fmt.bufPrint(&path_buf, TLS_DIR ++ "/{s}", .{name}) catch _exit(2);
        identity = mock_tls.Identity.load(cert_path, TLS_DIR ++ "/server.key") catch _exit(2);
    }
    const bad_request = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
    var all_expected = true;
    for (replies) |reply| {
        if (!waitFor(listen_fd, 10_000)) _exit(1);
        var conn: Conn = .{ .fd = accept(listen_fd, null, null) };
        if (conn.fd < 0) _exit(1);
        var tls_conn: mock_tls.Conn = undefined;
        if (identity != null) {
            // The handshake fails if and only if the client rejects the server
            if (mock_tls.Conn.accept(conn.fd, &identity.?)) |c| {
                tls_conn = c;
                conn.tls = &tls_conn;
            }
            if (conn.tls == null or reply.rejected) {
                all_expected = all_expected and conn.tls == null and reply.rejected;
                if (conn.tls) |t| t.deinit();
                _ = sys.closeFd(conn.fd);
                continue;
            }
        }

        if (!readRequest(&conn, reply)) {
            all_expected = false;
            _ = conn.send(bad_request);
        } else if (reply.response) |response| {
            _ = conn.send(response);
        }
        if (reply.keep_open) {
            var buf: [256]u8 = undefined;
            while (conn.recv(&buf) > 0) {}
        }
        if (conn.tls) |t| {
            if (!reply.no_close_notify) t.closeNotify();
            t.deinit();
        }
        _ = sys.closeFd(conn.fd);
    }
    _exit(if (all_expected) 0 else 1);
}

fn waitFor(fd: c_int, timeout_ms: c_int) bool {
    var pfd = [1]sys.pollfd{.{ .fd = fd, .events = sys.POLLIN, .revents = 0 }};
    return sys.pollFds(&pfd, 1, timeout_ms) > 0;
}

// Reads a request, its header and as many bytes of body as the header announces, and returns whether it is the request
// of the reply
fn readRequest(conn: *Conn, reply: Reply) bool {
    var request: [65536]u8 = undefined;
    var len: usize = 0;
    var body: ?usize = null;
    var body_len: usize = 0;
    while (len < request.len) {
        const n = conn.recv(request[len..]);
        if (n <= 0) return false;
        len += @intCast(n);
        if (body == null) {
            if (std.mem.indexOf(u8, request[0..len], "\r\n\r\n")) |end| {
                body = end + 4;
                if (std.mem.indexOf(u8, request[0..end], "Content-Length: ")) |cl| {
                    const digits = request[cl + "Content-Length: ".len .. end];
                    const digits_end = std.mem.indexOfNone(u8, digits, "0123456789") orelse digits.len;
                    body_len = std.fmt.parseInt(usize, digits[0..digits_end], 10) catch 0;
                }
            }
        }
        if (body) |b| if (len - b >= body_len) break;
    }

    var line_buf: [256]u8 = undefined;
    const request_line = std.fmt.bufPrint(&line_buf, "POST {s} HTTP/1.1\r\n", .{reply.path}) catch return false;
    const b = body orelse return false;
    if (!std.mem.startsWith(u8, request[0..len], request_line)) return false;
    const expected = reply.request orelse return true;
    return body_len == expected.len and std.mem.eql(u8, request[b..][0..expected.len], expected);
}

/// An HTTP response with the status 200 and a body, which the caller frees.
pub fn okResponse(body: []const u8) ![]u8 {
    return std.fmt.allocPrint(allocator, "HTTP/1.1 200 OK\r\nContent-Type: application/proto\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body });
}

/// The HTTP response of ListUnderlays with the routers of 1-ff00:0:111 and 1-ff00:0:112, and `n_local_ases` of them
/// (0, 1 or 2, in this order) as local ASes, which the caller frees.
pub fn underlaysResponse(n_local_ases: usize) ![]u8 {
    const ia_111 = try Ia.parse("1-ff00:0:111");
    const ia_112 = try Ia.parse("1-ff00:0:112");
    const gpa = sys.allocator;

    var router: std.ArrayList(u8) = .empty;
    defer router.deinit(gpa);
    try pb.putVarintField(&router, 1, ia_111.raw());
    try pb.putBytesField(&router, 2, "192.0.2.1:30042");
    try pb.putBytesField(&router, 3, &.{ 1, 2 });
    var other_router: std.ArrayList(u8) = .empty;
    defer other_router.deinit(gpa);
    try pb.putVarintField(&other_router, 1, ia_112.raw());
    try pb.putBytesField(&other_router, 2, "[2001:db8::1]:30042");
    try pb.putBytesField(&other_router, 3, &.{3});

    var local_as: std.ArrayList(u8) = .empty;
    defer local_as.deinit(gpa);
    try pb.putVarintField(&local_as, 1, ia_111.raw());
    try pb.putVarintField(&local_as, 2, 1472);
    var other_local_as: std.ArrayList(u8) = .empty;
    defer other_local_as.deinit(gpa);
    try pb.putVarintField(&other_local_as, 1, ia_112.raw());
    try pb.putVarintField(&other_local_as, 2, 1472);

    var udp: std.ArrayList(u8) = .empty;
    defer udp.deinit(gpa);
    try pb.putBytesField(&udp, 1, router.items);
    try pb.putBytesField(&udp, 1, other_router.items);
    if (n_local_ases >= 1) try pb.putBytesField(&udp, 2, local_as.items);
    if (n_local_ases >= 2) try pb.putBytesField(&udp, 2, other_local_as.items);

    var response: std.ArrayList(u8) = .empty;
    defer response.deinit(gpa);
    try pb.putBytesField(&response, 1, udp.items);
    return okResponse(response.items);
}
