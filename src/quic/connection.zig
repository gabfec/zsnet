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

//! The Zig API of the QUIC library: a QUIC client connection over SCION with one bidirectional stream, on a SCION
//! `Socket` that the connection owns. The C API (`root.zig`, `scion/scion_quic.h`) wraps it. The QUIC transport is
//! `conn.zig`, the TLS handshake `tls.zig`.
//!
//! The connection does not block on its own: `wait` (or `poll` on `fd` and then `process`) drives it, `read` returns
//! `error.WouldBlock` while no data is there.

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const Ia = @import("../ia.zig").Ia;
const SocketAddr = @import("../addr.zig").SocketAddr;
const Network = @import("../control_plane/network.zig").Network;
const PathPolicy = @import("../control_plane/policy.zig").PathPolicy;
const Socket = @import("../data_plane/socket.zig").Socket;
const conn_mod = @import("conn.zig");
const Conn = conn_mod.Conn;
const Tls = @import("tls.zig").Tls;

const gpa = sys.allocator;

/// The settings of a connection (`struct scion_quic_config`).
pub const Options = struct {
    /// The application protocol (ALPN) the server must agree to.
    alpn: []const u8,
    /// The name of the server (SNI); with `ca_pem` it is checked against the certificate of the server.
    server_name: ?[]const u8 = null,
    /// CA certificates (PEM) to verify the server with. Without them the server is not verified.
    ca_pem: ?[]const u8 = null,
    /// The local address to bind to, otherwise any address of the local address family.
    local_addr: ?SocketAddr = null,
    /// The path policy of the socket, otherwise the default one.
    policy: ?PathPolicy = null,
    /// Prints a log of the QUIC packets to the standard error.
    debug: bool = false,
};

/// A QUIC client connection with one bidirectional stream.
pub const Connection = struct {
    socket: *Socket,
    conn: Conn,
    /// Why the connection closed, once it is closed.
    err: ?Error = null,

    /// Opens a SCION socket of the network, connects it to the server `addr` in the AS `ia` and starts the QUIC
    /// handshake (`scion_quic_connect`); the handshake goes on in `process` and `wait`. Data can be written right away,
    /// it is sent once the handshake is done. `error.TlsSetupFail` for TLS settings that cannot be used (an ALPN that
    /// is too long, CA certificates that cannot be parsed).
    pub fn connect(network: *const Network, addr: SocketAddr, ia: Ia, options: Options) Error!*Connection {
        const socket = try Socket.open(network.localAddrFamily(), .udp, network);
        errdefer socket.destroy();
        if (options.policy) |p| try socket.setPolicy(p);
        if (options.local_addr) |a| try socket.bind(a);
        try socket.connect(addr, ia);

        // The steps below are kept out of line: inlined into one function, each kept its own stack space (together
        // 15 KB on the ESP32); as calls they reuse it.
        const tls = @call(.never_inline, Tls.init, .{ options.alpn, options.server_name, options.ca_pem }) catch |e| {
            return if (e == error.OutOfMemory) error.OutOfMemory else error.TlsSetupFail;
        };
        const self = gpa.create(Connection) catch {
            var t = tls;
            t.deinit();
            return error.OutOfMemory;
        };
        errdefer gpa.destroy(self);
        self.socket = socket;
        self.err = null;
        // The connection takes over the TLS state. It is built in place: a Conn is 11 KB on the ESP32, copies of
        // it overflowed the stack of a 32 KB task.
        try @call(.never_inline, Conn.init, .{ &self.conn, tls, options.debug });
        // Sends the Initial packet
        @call(.never_inline, flush, .{self});
        if (self.conn.closed) {
            const err = self.err.?;
            self.conn.deinit();
            return err; // self and the socket are freed by the errdefers
        }
        return self;
    }

    /// Closes the connection (with a CONNECTION_CLOSE to the server if it is open) and frees it, with its socket
    /// (`scion_quic_close`).
    pub fn close(self: *Connection) void {
        if (!self.conn.closed) {
            self.flush();
            self.conn.close();
            self.flush();
        }
        self.conn.deinit();
        self.socket.destroy();
        gpa.destroy(self);
    }

    /// The file descriptor of the socket, to wait for packets with `poll` (`scion_quic_getfd`).
    pub fn fd(self: *const Connection) c_int {
        return self.socket.fd;
    }

    /// The milliseconds until the connection must be processed (`process`) even if no packet arrives: 0 right away or
    /// when it is closed, null for no deadline (`scion_quic_timeout`).
    pub fn timeout(self: *const Connection) ?u32 {
        if (self.conn.closed) return 0;
        const expiry = self.conn.expiry() orelse return null;
        const now = sys.monotonicNs();
        if (expiry <= now) return 0;
        const ms = (expiry - now + std.time.ns_per_ms - 1) / std.time.ns_per_ms;
        return @intCast(@min(ms, std.math.maxInt(i32)));
    }

    /// Receives the packets that arrived, handles the timers and sends what is due, without blocking
    /// (`scion_quic_process`). Returns the error the connection closed with: `error.QuicClosed` (also when the server
    /// closed it after the exchange) or `error.QuicHandshakeFail`.
    pub fn process(self: *Connection) Error!void {
        try self.check();
        const c = &self.conn;
        var buf: [2048]u8 = undefined;
        while (!c.closed) {
            const iov = [_]sys.iovec{.{ .base = &buf, .len = buf.len }};
            // error.WouldBlock, or a packet the socket could not decode
            const msg = self.socket.recvMsg(&iov, null, sys.MSG_DONTWAIT, null) catch break;
            c.receiveDatagram(buf[0..msg.len], sys.monotonicNs());
            // Send the ACKs (and what the packet allows to send) right away
            self.flush();
        }
        const now = sys.monotonicNs();
        if (c.expiry()) |e| if (e <= now) c.onTimeout(now);
        self.flush();
        self.updateError();
        return self.check();
    }

    /// Waits until a packet arrives, a timer of the connection expires or `timeout_ms` passed (null: no limit), then
    /// processes the connection (`scion_quic_wait`).
    pub fn wait(self: *Connection, timeout_ms: ?u32) Error!void {
        try self.check();
        var wait_ms: c_int = if (self.timeout()) |t| @intCast(t) else -1;
        if (timeout_ms) |t| {
            const limit: c_int = @intCast(@min(t, std.math.maxInt(i32)));
            if (wait_ms < 0 or limit < wait_ms) wait_ms = limit;
        }
        var pfd = [_]sys.pollfd{.{ .fd = self.fd(), .events = sys.POLLIN, .revents = 0 }};
        _ = sys.pollFds(&pfd, 1, wait_ms);
        return self.process();
    }

    /// Whether the handshake is done and the connection is open (`scion_quic_is_established`).
    pub fn isEstablished(self: *const Connection) bool {
        return self.conn.established and !self.conn.closed;
    }

    /// Queues data on the stream and sends what can be sent (`scion_quic_write`). `error.Generic` after `shutdown`.
    pub fn write(self: *Connection, data: []const u8) Error!void {
        try self.check();
        if (self.conn.fin_requested) return error.Generic;
        if (data.len > 0) try self.conn.write(data);
        self.flush();
        return self.check();
    }

    /// Finishes the stream: the server gets the end of the stream after the data that was written
    /// (`scion_quic_shutdown`).
    pub fn shutdown(self: *Connection) Error!void {
        try self.check();
        self.conn.fin_requested = true;
        self.flush();
        return self.check();
    }

    /// Reads data that the server sent on the stream (`scion_quic_read`): the number of bytes, 0 once the server
    /// finished the stream and everything was read, `error.WouldBlock` if no data is there yet.
    pub fn read(self: *Connection, buf: []u8) Error!usize {
        const c = &self.conn;
        const n = c.read(buf) orelse {
            try self.check();
            return error.WouldBlock;
        };
        // The data left the buffer: let the server send more
        if (!c.closed) self.flush();
        return n;
    }

    /// Why the connection closed, as text in `buf` (at least 160 bytes for the whole text): the TLS alert and its
    /// reason, the error of the server, or the idle timeout. Null while it is open.
    pub fn closeDetail(self: *const Connection, buf: []u8) ?[]const u8 {
        if (!self.conn.closed) return null;
        return self.conn.describeClose(buf);
    }

    /// Sends what the connection has to send.
    fn flush(self: *Connection) void {
        var buf: [conn_mod.MAX_UDP_PAYLOAD]u8 = undefined;
        while (true) {
            const n = self.conn.nextDatagram(&buf, sys.monotonicNs());
            if (n == 0) break;
            // A lost packet is recovered by QUIC, errors are not fatal here
            _ = self.socket.sendMsg(buf[0..n], .connected, Ia.fromRaw(0), null, 0) catch {};
        }
        self.updateError();
    }

    fn updateError(self: *Connection) void {
        if (self.conn.closed and self.err == null) {
            self.err = if (!self.conn.established) error.QuicHandshakeFail else error.QuicClosed;
        }
    }

    /// The error of a closed connection.
    fn check(self: *const Connection) Error!void {
        if (self.conn.closed) return self.err orelse error.QuicClosed;
    }
};

// The tests against a QUIC server are in quic_tests.zig (`zig build test-quic`), these need none.

const testing = std.testing;
const fx = @import("../data_plane/socket_fixture.zig");

test "Connection.connect rejects TLS settings that cannot be used" {
    var f = fx.Fixture.init();
    defer f.deinit();
    const long_alpn: [299]u8 = @splat('a');
    try testing.expectError(error.TlsSetupFail, Connection.connect(&f.network, fx.loopbackAddr(30001), f.ia(), .{ .alpn = &long_alpn }));
    const garbage = "-----BEGIN CERTIFICATE-----\nnot a certificate\n-----END CERTIFICATE-----\n";
    try testing.expectError(error.TlsSetupFail, Connection.connect(&f.network, fx.loopbackAddr(30001), f.ia(), .{ .alpn = "test", .ca_pem = garbage }));
}

test "Connection waits for a silent server" {
    var f = fx.Fixture.init();
    defer f.deinit();
    // A bound socket that never answers
    const silent = f.boundUdp();
    defer silent.destroy();

    const conn = try Connection.connect(&f.network, fx.boundAddress(silent), f.ia(), .{ .alpn = "test" });
    defer conn.close();
    try testing.expect(conn.fd() >= 0);
    const timeout = conn.timeout().?; // the retransmission timer of the Initial packet
    try testing.expect(timeout > 0 and timeout <= 1000);

    try conn.wait(20);
    try testing.expect(!conn.isEstablished());
    try conn.process();
    var buf: [4]u8 = undefined;
    try testing.expectError(error.WouldBlock, conn.read(&buf));
    // Written data waits for the handshake
    try conn.write("data");
    try conn.shutdown();
    try testing.expectError(error.Generic, conn.write("late"));

    // The Initial packet of the client reaches the server (padded to the full datagram size)
    var packet: [2048]u8 = undefined;
    fx.setReceiveTimeout(silent, 2000);
    try testing.expectEqual(1200, (try fx.recv(silent, &packet, 0)).len);
}
