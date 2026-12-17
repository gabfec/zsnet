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

//! The tests of the QUIC library (csnet: tests/unit/quic/test_quic.c), through its C API, against the QUIC server of
//! csnet's tests (ngtcp2 with picotls and mbedTLS, in its own thread), over SCION in the local AS (loopback). The
//! server is a different QUIC implementation, so the tests check that the client interoperates.

const std = @import("std");
const testing = std.testing;
const sys = @import("../sys.zig");
const errors = @import("../error.zig");
const root = @import("root.zig");
const QuicConn = root.QuicConn;
const Config = root.Config;
const fx = @import("../data_plane/socket_fixture.zig");
const Network = @import("../control_plane/network.zig").Network;
const sockaddr = @import("../util/sockaddr.zig");

const TIMEOUT_MS = 5000;
const ALPN = "test";
const SERVER_NAME = "quic.test";

const Mode = enum(c_int) { echo = 0, bulk = 1, close = 2, empty = 3 };

const Server = opaque {};
extern fn quic_test_peer_start(network: *Network, mode: c_int, bulk_len: usize, stream_window: usize, drop_every: usize, addr: *sys.sockaddr_in) ?*Server;
extern fn quic_test_peer_stop(server: *Server, handshake_done: *bool, received_fin: *bool, received: *?[*]const u8, received_len: *usize) void;
extern fn quic_test_peer_free(server: *Server) void;
extern fn quic_test_peer_data_dir() [*:0]const u8;

const scion_quic_connect = root.scion_quic_connect;
const scion_quic_getfd = root.scion_quic_getfd;
const scion_quic_timeout = root.scion_quic_timeout;
const scion_quic_process = root.scion_quic_process;
const scion_quic_wait = root.scion_quic_wait;
const scion_quic_is_established = root.scion_quic_is_established;
const scion_quic_write = root.scion_quic_write;
const scion_quic_shutdown = root.scion_quic_shutdown;
const scion_quic_read = root.scion_quic_read;
const scion_quic_close = root.scion_quic_close;

fn code(e: errors.Error) isize {
    return errors.code(e);
}

fn config() Config {
    return .{ .alpn = ALPN, .server_name = null, .ca_pem = null, .ca_pem_len = 0, .local_addr = null, .local_addrlen = 0, .policy = null, .debug = false };
}

/// The test server and what it saw once it stopped.
const TestServer = struct {
    server: *Server,
    addr: sys.sockaddr_in,
    handshake_done: bool = false,
    received_fin: bool = false,
    received: []const u8 = &.{},

    fn start(f: *Fixture, mode: Mode, opts: struct { bulk_len: usize = 0, stream_window: usize = 0, drop_every: usize = 0 }) TestServer {
        var addr: sys.sockaddr_in = undefined;
        const server = quic_test_peer_start(&f.network, @intFromEnum(mode), opts.bulk_len, opts.stream_window, opts.drop_every, &addr) orelse @panic("server");
        return .{ .server = server, .addr = addr };
    }

    fn stop(self: *TestServer) void {
        var received: ?[*]const u8 = null;
        var len: usize = 0;
        quic_test_peer_stop(self.server, &self.handshake_done, &self.received_fin, &received, &len);
        self.received = if (received) |r| r[0..len] else &.{};
    }

    fn free(self: *TestServer) void {
        quic_test_peer_free(self.server);
    }
};

const Fixture = fx.Fixture;

fn connectTo(f: *Fixture, server: *const TestServer, cfg: *const Config) !*QuicConn {
    var conn: ?*QuicConn = null;
    try testing.expectEqual(0, scion_quic_connect(&conn, @ptrCast(&f.network), @ptrCast(&server.addr), @sizeOf(sys.sockaddr_in), f.ia().raw(), cfg));
    return conn.?;
}

/// Processes the connection until it is established; returns the error if it fails.
fn waitEstablished(conn: *QuicConn) !c_int {
    const start = sys.monotonicMs();
    while (!scion_quic_is_established(conn)) {
        const ret = scion_quic_wait(conn, 50);
        if (ret != 0) return ret;
        try testing.expect(sys.monotonicMs() - start < TIMEOUT_MS);
    }
    return 0;
}

/// Reads the stream until the server finished it, reading at most `chunk` bytes at a time.
fn readAll(conn: *QuicConn, buf: []u8, chunk: usize) !usize {
    var len: usize = 0;
    const start = sys.monotonicMs();
    while (true) {
        const want = @min(buf.len - len, chunk);
        const n = scion_quic_read(conn, buf[len..].ptr, want);
        if (n > 0) {
            len += @intCast(n);
            continue;
        }
        if (n == 0) return len;
        try testing.expectEqual(code(error.WouldBlock), n);
        try testing.expectEqual(0, scion_quic_wait(conn, 50));
        try testing.expect(sys.monotonicMs() - start < TIMEOUT_MS);
    }
}

/// A file of the test data of the QUIC tests (the certificates of csnet's tests).
fn readTestFile(comptime name: []const u8) ![]u8 {
    var path_buf: [512]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, "{s}/{s}", .{ std.mem.span(quic_test_peer_data_dir()), name });
    return sys.readFile(path);
}

fn verifyingConfig(ca: []const u8, server_name: [*:0]const u8) Config {
    var c = config();
    c.server_name = server_name;
    c.ca_pem = ca.ptr;
    c.ca_pem_len = ca.len;
    return c;
}

test "quic_connect_rejects_invalid_arguments" {
    var f = Fixture.init();
    defer f.deinit();
    const addr = sockaddr.toRaw(fx.loopbackAddr(30001));
    var conn: ?*QuicConn = null;
    const ia = f.ia().raw();
    var cfg = config();

    try testing.expectEqual(code(error.Generic), scion_quic_connect(&conn, @ptrCast(&f.network), addr.ptr(), addr.len, ia, null));
    var no_alpn = config();
    no_alpn.alpn = null;
    try testing.expectEqual(code(error.Generic), scion_quic_connect(&conn, @ptrCast(&f.network), addr.ptr(), addr.len, ia, &no_alpn));
    try testing.expectEqual(code(error.Generic), scion_quic_connect(&conn, null, addr.ptr(), addr.len, ia, &cfg));
    try testing.expectEqual(code(error.Generic), scion_quic_connect(&conn, @ptrCast(&f.network), addr.ptr(), @sizeOf(sys.sockaddr_storage) + 1, ia, &cfg));
    try testing.expect(conn == null);
}

test "quic_rejects_invalid_tls_settings" {
    var f = Fixture.init();
    defer f.deinit();
    const addr = sockaddr.toRaw(fx.loopbackAddr(30001));
    var conn: ?*QuicConn = null;
    const ia = f.ia().raw();

    const long_alpn: [299:0]u8 = @splat('a');
    var cfg = config();
    cfg.alpn = &long_alpn;
    try testing.expectEqual(code(error.TlsSetupFail), scion_quic_connect(&conn, @ptrCast(&f.network), addr.ptr(), addr.len, ia, &cfg));

    const garbage = "-----BEGIN CERTIFICATE-----\nnot a certificate\n-----END CERTIFICATE-----\n";
    cfg = config();
    cfg.ca_pem = garbage;
    cfg.ca_pem_len = garbage.len;
    try testing.expectEqual(code(error.TlsSetupFail), scion_quic_connect(&conn, @ptrCast(&f.network), addr.ptr(), addr.len, ia, &cfg));
    try testing.expect(conn == null);

    scion_quic_close(null); // no-op
}

test "quic_round_trip" {
    var f = Fixture.init();
    defer f.deinit();
    var server = TestServer.start(&f, .echo, .{});
    const cfg = config();
    const conn = try connectTo(&f, &server, &cfg);

    // Before the handshake: nothing to read, writes are queued.
    try testing.expect(!scion_quic_is_established(conn));
    var buf: [64]u8 = undefined;
    try testing.expectEqual(code(error.WouldBlock), scion_quic_read(conn, &buf, buf.len));
    try testing.expectEqual(6, scion_quic_write(conn, "hello ", 6));
    try testing.expectEqual(4, scion_quic_write(conn, "QUIC", 4));
    try testing.expectEqual(0, scion_quic_shutdown(conn));
    try testing.expectEqual(code(error.Generic), scion_quic_write(conn, "late", 4)); // after the FIN

    try testing.expectEqual(0, try waitEstablished(conn));
    const len = try readAll(conn, &buf, buf.len);
    try testing.expectEqualStrings("echo: hello QUIC", buf[0..len]);
    try testing.expectEqual(0, scion_quic_read(conn, &buf, buf.len)); // end of stream, again

    scion_quic_close(conn);
    server.stop();
    defer server.free();
    try testing.expect(server.handshake_done);
    try testing.expect(server.received_fin);
    try testing.expectEqualStrings("hello QUIC", server.received);
}

test "quic_empty_streams" {
    var f = Fixture.init();
    defer f.deinit();
    var server = TestServer.start(&f, .empty, .{});
    const cfg = config();
    const conn = try connectTo(&f, &server, &cfg);
    try testing.expectEqual(0, scion_quic_shutdown(conn)); // the FIN without data
    var buf: [16]u8 = undefined;
    try testing.expectEqual(0, try readAll(conn, &buf, buf.len)); // the FIN of the server without data

    scion_quic_close(conn);
    server.stop();
    defer server.free();
    try testing.expect(server.received_fin);
    try testing.expectEqual(0, server.received.len);
}

test "quic_receives_beyond_window" {
    var f = Fixture.init();
    defer f.deinit();
    // 512 KB: 8 times the stream window and 4 times the connection window of the client, and a byte that is not sent
    const bulk = 512 * 1024;
    const buf = try testing.allocator.alloc(u8, bulk + 1);
    defer testing.allocator.free(buf);
    var server = TestServer.start(&f, .bulk, .{ .bulk_len = bulk });
    const cfg = config();
    const conn = try connectTo(&f, &server, &cfg);
    try testing.expectEqual(0, scion_quic_shutdown(conn));

    const len = try readAll(conn, buf, 1000); // small reads: the window grows only as the client reads
    try testing.expectEqual(bulk, len);
    for (buf[0..bulk], 0..) |b, i| {
        if (b != @as(u8, @intCast(i % 251))) {
            std.debug.print("byte {d} is {d}, expected {d}\n", .{ i, b, i % 251 });
            return error.TestUnexpectedResult;
        }
    }

    scion_quic_close(conn);
    server.stop();
    server.free();
}

test "quic_sends_beyond_server_window" {
    var f = Fixture.init();
    defer f.deinit();
    // The server allows 16 KB at a time and extends the window as it receives: the client must resume.
    var server = TestServer.start(&f, .echo, .{ .stream_window = 16 * 1024 });
    const cfg = config();
    const conn = try connectTo(&f, &server, &cfg);
    const data = try testing.allocator.alloc(u8, 300 * 1000);
    defer testing.allocator.free(data);
    for (data, 0..) |*b, i| b.* = @truncate(i * 7);
    try testing.expectEqual(@as(isize, @intCast(data.len)), scion_quic_write(conn, data.ptr, data.len));
    try testing.expectEqual(0, scion_quic_shutdown(conn));

    const echo = try testing.allocator.alloc(u8, data.len + 7);
    defer testing.allocator.free(echo);
    try testing.expectEqual(data.len + 6, try readAll(conn, echo, 4096));
    try testing.expectEqualStrings("echo: ", echo[0..6]);
    try testing.expectEqualSlices(u8, data, echo[6 .. data.len + 6]);

    scion_quic_close(conn);
    server.stop();
    defer server.free();
    try testing.expectEqualSlices(u8, data, server.received);
}

test "quic_retransmits_lost_data" {
    var f = Fixture.init();
    defer f.deinit();
    // The server loses packets, so the client retransmits data it sent before the following writes
    var server = TestServer.start(&f, .echo, .{ .drop_every = 5 });
    const cfg = config();
    const conn = try connectTo(&f, &server, &cfg);
    try testing.expectEqual(0, try waitEstablished(conn));
    const data = try testing.allocator.alloc(u8, 100 * 1000);
    defer testing.allocator.free(data);
    for (data, 0..) |*b, i| b.* = @truncate(i * 13);
    var off: usize = 0;
    while (off < data.len) : (off += 1000) {
        try testing.expectEqual(1000, scion_quic_write(conn, data[off..].ptr, 1000));
        try testing.expectEqual(0, scion_quic_wait(conn, 1));
    }
    try testing.expectEqual(0, scion_quic_shutdown(conn));

    const echo = try testing.allocator.alloc(u8, data.len + 7);
    defer testing.allocator.free(echo);
    try testing.expectEqual(data.len + 6, try readAll(conn, echo, 4096));
    try testing.expectEqualStrings("echo: ", echo[0..6]);
    try testing.expectEqualSlices(u8, data, echo[6 .. data.len + 6]);

    scion_quic_close(conn);
    server.stop();
    defer server.free();
    try testing.expectEqualSlices(u8, data, server.received);
}

test "quic_verifies_the_server" {
    var f = Fixture.init();
    defer f.deinit();
    var server = TestServer.start(&f, .echo, .{});
    const ca = try readTestFile("ca.pem");
    defer sys.allocator.free(ca);
    const cfg = verifyingConfig(ca, SERVER_NAME);
    const conn = try connectTo(&f, &server, &cfg);
    try testing.expectEqual(8, scion_quic_write(conn, "verified", 8));
    try testing.expectEqual(0, scion_quic_shutdown(conn));
    try testing.expectEqual(0, try waitEstablished(conn));
    var buf: [32]u8 = undefined;
    const len = try readAll(conn, &buf, buf.len);
    try testing.expectEqualStrings("echo: verified", buf[0..len]);

    scion_quic_close(conn);
    server.stop();
    server.free();
}

/// Checks that the handshake fails, and the reason that the connection gives for it.
fn expectHandshakeFailure(cfg: *const Config, detail: []const u8) !void {
    var f = Fixture.init();
    defer f.deinit();
    var server = TestServer.start(&f, .echo, .{});
    const conn = try connectTo(&f, &server, cfg);
    try testing.expectEqual(6, scion_quic_write(conn, "secret", 6));
    try testing.expectEqual(errors.code(error.QuicHandshakeFail), try waitEstablished(conn));
    try testing.expect(!scion_quic_is_established(conn));
    var text: [160]u8 = undefined;
    try testing.expectEqualStrings(detail, conn.closeDetail(&text).?);
    var buf: [16]u8 = undefined;
    try testing.expectEqual(code(error.QuicHandshakeFail), scion_quic_read(conn, &buf, buf.len));
    try testing.expectEqual(code(error.QuicHandshakeFail), scion_quic_write(conn, "more", 4));
    try testing.expectEqual(errors.code(error.QuicHandshakeFail), scion_quic_process(conn));

    scion_quic_close(conn);
    server.stop();
    defer server.free();
    try testing.expectEqual(0, server.received.len); // no application data reached the server
}

test "quic_rejects_a_wrong_server_name" {
    const ca = try readTestFile("ca.pem");
    defer sys.allocator.free(ca);
    const detail = "TLS alert bad_certificate (42): the certificate is not for the server name";
    try expectHandshakeFailure(&verifyingConfig(ca, "other.test"), detail);
}

test "quic_rejects_an_untrusted_certificate" {
    const ca = try readTestFile("other_ca.pem");
    defer sys.allocator.free(ca);
    const detail = "TLS alert bad_certificate (42): the certificate is not issued by a trusted CA";
    try expectHandshakeFailure(&verifyingConfig(ca, SERVER_NAME), detail);
}

test "quic_rejects_a_wrong_alpn" {
    var cfg = config();
    cfg.alpn = "other";
    try expectHandshakeFailure(&cfg, "the server sent TLS alert no_application_protocol (120)");
}

test "quic_reports_server_close" {
    var f = Fixture.init();
    defer f.deinit();
    var server = TestServer.start(&f, .close, .{});
    const cfg = config();
    const conn = try connectTo(&f, &server, &cfg);
    var ret: c_int = 0;
    const start = sys.monotonicMs();
    while (ret == 0) {
        ret = scion_quic_wait(conn, 50);
        try testing.expect(sys.monotonicMs() - start < TIMEOUT_MS);
    }
    try testing.expectEqual(errors.code(error.QuicClosed), ret);
    try testing.expect(!scion_quic_is_established(conn));
    var text: [160]u8 = undefined;
    try testing.expectEqualStrings("the server closed it (application error 0x2a)", conn.closeDetail(&text).?);
    var buf: [16]u8 = undefined;
    try testing.expectEqual(code(error.QuicClosed), scion_quic_read(conn, &buf, buf.len));
    try testing.expectEqual(code(error.QuicClosed), scion_quic_write(conn, "x", 1));
    try testing.expectEqual(errors.code(error.QuicClosed), scion_quic_shutdown(conn));

    scion_quic_close(conn);
    server.stop();
    server.free();
}

test "quic_waits_for_a_silent_server" {
    var f = Fixture.init();
    defer f.deinit();
    // A bound socket that never answers
    const silent = f.boundUdp();
    defer silent.destroy();
    const addr = sockaddr.toRaw(fx.boundAddress(silent));

    const cfg = config();
    var conn: ?*QuicConn = null;
    try testing.expectEqual(0, scion_quic_connect(&conn, @ptrCast(&f.network), addr.ptr(), addr.len, f.ia().raw(), &cfg));

    var fd: c_int = -1;
    try testing.expectEqual(0, scion_quic_getfd(conn.?, &fd));
    try testing.expect(fd >= 0);
    const timeout = scion_quic_timeout(conn.?); // the retransmission timer of the Initial packet
    try testing.expect(timeout > 0 and timeout <= 1000);

    const start = sys.monotonicMs();
    try testing.expectEqual(0, scion_quic_wait(conn.?, 100));
    try testing.expect(sys.monotonicMs() - start >= 90); // waited, nothing arrived
    try testing.expect(!scion_quic_is_established(conn.?));
    try testing.expectEqual(0, scion_quic_process(conn.?));
    var buf: [4]u8 = undefined;
    try testing.expectEqual(code(error.WouldBlock), scion_quic_read(conn.?, &buf, buf.len));

    // The Initial packets of the client reach the server (padded to the full datagram size).
    var packet: [2048]u8 = undefined;
    fx.setReceiveTimeout(silent, 2000);
    try testing.expectEqual(1200, (try fx.recv(silent, &packet, 0)).len);

    scion_quic_close(conn.?);
}

test "quic_zig_api_round_trip" {
    const Connection = @import("connection.zig").Connection;
    var f = Fixture.init();
    defer f.deinit();
    var server = TestServer.start(&f, .echo, .{});
    const ca = try readTestFile("ca.pem");
    defer sys.allocator.free(ca);
    const addr = try sockaddr.fromRaw(@ptrCast(&server.addr), @sizeOf(sys.sockaddr_in));
    const conn = try Connection.connect(&f.network, addr, f.ia(), .{ .alpn = ALPN, .server_name = SERVER_NAME, .ca_pem = ca });

    try conn.write("hello ");
    try conn.write("Zig");
    try conn.shutdown();
    const start = sys.monotonicMs();
    while (!conn.isEstablished()) {
        try conn.wait(50);
        try testing.expect(sys.monotonicMs() - start < TIMEOUT_MS);
    }
    var buf: [64]u8 = undefined;
    var len: usize = 0;
    while (true) {
        const n = conn.read(buf[len..]) catch |e| switch (e) {
            error.WouldBlock => {
                try conn.wait(50);
                try testing.expect(sys.monotonicMs() - start < TIMEOUT_MS);
                continue;
            },
            else => return e,
        };
        if (n == 0) break;
        len += n;
    }
    try testing.expectEqualStrings("echo: hello Zig", buf[0..len]);

    conn.close();
    server.stop();
    defer server.free();
    try testing.expect(server.received_fin);
    try testing.expectEqualStrings("hello Zig", server.received);
}
