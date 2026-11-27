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

//! The QUIC library `scion_quic`: QUIC client connections over SCION with one bidirectional stream, the C API of
//! `include/scion/scion_quic.h` (csnet: lib/quic/quic.c). Like csnet's, it sits on top of the C API of the library:
//! the SCION socket is used through `scion_socket` & co., which are declared here. It is compiled into `libscion.a`
//! with `zig build -Dquic` (one compilation, which shares the cryptography and the certificate code with the
//! library). The QUIC transport is `conn.zig`, the TLS handshake `tls.zig`.

const std = @import("std");
const sys = @import("../sys.zig");
const errors = @import("../error.zig");
const conn_mod = @import("conn.zig");
const Conn = conn_mod.Conn;
const Tls = @import("tls.zig").Tls;

const gpa = sys.allocator;

// The C API of libscion that the library uses
const ScionSocket = opaque {};
const ScionNetwork = opaque {};
const SCION_SOCK_DGRAM: c_int = sys.SOCK_DGRAM;
const SCION_PROTO_UDP: c_int = 17;
extern fn scion_socket(sock: *?*ScionSocket, family: c_int, ty: c_int, proto: c_int, net: *ScionNetwork) c_int;
extern fn scion_setsockpolicy(sock: *ScionSocket, policy: *const anyopaque) c_int;
extern fn scion_bind(sock: *ScionSocket, addr: *const sys.sockaddr, len: sys.socklen_t) c_int;
extern fn scion_connect(sock: *ScionSocket, addr: *const sys.sockaddr, len: sys.socklen_t, ia: u64) c_int;
extern fn scion_getsockname(sock: *ScionSocket, addr: ?*sys.sockaddr, len: ?*sys.socklen_t, ia: ?*u64) c_int;
extern fn scion_getsockfd(sock: *const ScionSocket, fd: *c_int) c_int;
extern fn scion_sendmsg(sock: *ScionSocket, msg: *const sys.msghdr, flags: c_int, ia: u64, path: ?*anyopaque) isize;
extern fn scion_recvmsg(sock: *ScionSocket, msg: *sys.msghdr, flags: c_int, ia: ?*u64, path: ?*anyopaque) isize;
extern fn scion_close(sock: *ScionSocket) c_int;
extern fn scion_network_get_local_addr_family(net: *const ScionNetwork) c_int;

/// `struct scion_quic_config`
pub const Config = extern struct {
    alpn: ?[*:0]const u8,
    server_name: ?[*:0]const u8,
    ca_pem: ?[*]const u8,
    ca_pem_len: usize,
    local_addr: ?*const sys.sockaddr,
    local_addrlen: sys.socklen_t,
    policy: ?*const anyopaque,
    debug: bool,
};

/// `struct scion_quic_conn`
pub const QuicConn = struct {
    socket: ?*ScionSocket = null,
    fd: c_int = -1,
    conn: ?Conn = null,
    /// Why the connection closed (a code of the C API), once it is closed.
    err: c_int = 0,

    /// Sends what the connection has to send.
    fn flush(self: *QuicConn) void {
        const c = &(self.conn orelse return);
        var buf: [conn_mod.MAX_UDP_PAYLOAD]u8 = undefined;
        while (true) {
            const n = c.nextDatagram(&buf, sys.monotonicNs());
            if (n == 0) break;
            var iov: sys.iovec = .{ .base = &buf, .len = n };
            var msg = std.mem.zeroes(sys.msghdr);
            msg.iov = @ptrCast(&iov);
            msg.iovlen = 1;
            // A lost packet is recovered by QUIC, errors are not fatal here
            _ = scion_sendmsg(self.socket.?, &msg, 0, 0, null);
        }
        self.updateError();
    }

    fn updateError(self: *QuicConn) void {
        const c = &(self.conn orelse return);
        if (c.closed and self.err == 0) {
            self.err = errors.code(if (!c.established) error.QuicHandshakeFail else error.QuicClosed);
        }
    }

    fn isClosed(self: *const QuicConn) bool {
        return if (self.conn) |c| c.closed else true;
    }

    fn openSocket(self: *QuicConn, network: *ScionNetwork, addr: *const sys.sockaddr, addrlen: sys.socklen_t, ia: u64, config: *const Config) c_int {
        var ret = scion_socket(&self.socket, scion_network_get_local_addr_family(network), SCION_SOCK_DGRAM, SCION_PROTO_UDP, network);
        if (ret != 0) return ret;
        if (config.policy) |p| {
            ret = scion_setsockpolicy(self.socket.?, p);
            if (ret != 0) return ret;
        }
        if (config.local_addr) |a| {
            ret = scion_bind(self.socket.?, a, config.local_addrlen);
            if (ret != 0) return ret;
        }
        ret = scion_connect(self.socket.?, addr, addrlen, ia);
        if (ret != 0) return ret;
        return scion_getsockfd(self.socket.?, &self.fd);
    }
};

fn destroy(q: *QuicConn) void {
    if (q.conn) |*c| c.deinit();
    if (q.socket) |s| _ = scion_close(s);
    gpa.destroy(q);
}

pub export fn scion_quic_connect(
    conn: ?*?*QuicConn,
    network: ?*ScionNetwork,
    addr: ?*const sys.sockaddr,
    addrlen: sys.socklen_t,
    ia: u64,
    config: ?*const Config,
) callconv(.c) c_int {
    const out = conn orelse return errors.code(error.Generic);
    const net = network orelse return errors.code(error.Generic);
    const a = addr orelse return errors.code(error.Generic);
    const cfg = config orelse return errors.code(error.Generic);
    const alpn = cfg.alpn orelse return errors.code(error.Generic);
    if (addrlen > @sizeOf(sys.sockaddr_storage)) return errors.code(error.Generic);

    const q = gpa.create(QuicConn) catch return errors.code(error.OutOfMemory);
    q.* = .{};
    const ret = q.openSocket(net, a, addrlen, ia, cfg);
    if (ret != 0) {
        destroy(q);
        return ret;
    }

    const ca: ?[]const u8 = if (cfg.ca_pem) |p| p[0..cfg.ca_pem_len] else null;
    const server_name: ?[]const u8 = if (cfg.server_name) |n| std.mem.span(n) else null;
    const t = Tls.init(std.mem.span(alpn), server_name, ca) catch |e| {
        destroy(q);
        return errors.code(if (e == error.OutOfMemory) error.OutOfMemory else error.TlsSetupFail);
    };
    q.conn = Conn.init(t, cfg.debug) catch {
        destroy(q);
        return errors.code(error.OutOfMemory);
    };

    q.flush(); // sends the Initial packet
    if (q.isClosed()) {
        const err = q.err;
        destroy(q);
        return err;
    }
    out.* = q;
    return 0;
}

pub export fn scion_quic_getfd(conn: *const QuicConn, fd: *c_int) callconv(.c) c_int {
    fd.* = conn.fd;
    return 0;
}

pub export fn scion_quic_timeout(conn: *const QuicConn) callconv(.c) c_int {
    const c = &(conn.conn orelse return 0);
    if (c.closed) return 0;
    const expiry = c.expiry() orelse return -1;
    const now = sys.monotonicNs();
    if (expiry <= now) return 0;
    const ms = (expiry - now + std.time.ns_per_ms - 1) / std.time.ns_per_ms;
    return @intCast(@min(ms, std.math.maxInt(i32)));
}

pub export fn scion_quic_process(conn: *QuicConn) callconv(.c) c_int {
    if (conn.isClosed()) return conn.err;
    const c = &conn.conn.?;
    var buf: [2048]u8 = undefined;
    while (!c.closed) {
        var iov: sys.iovec = .{ .base = &buf, .len = buf.len };
        var from = std.mem.zeroes(sys.sockaddr_storage);
        var msg = std.mem.zeroes(sys.msghdr);
        msg.name = @ptrCast(&from);
        msg.namelen = @sizeOf(sys.sockaddr_storage);
        msg.iov = @ptrCast(&iov);
        msg.iovlen = 1;
        const n = scion_recvmsg(conn.socket.?, &msg, sys.MSG_DONTWAIT, null, null);
        if (n < 0) break; // SCION_ERR_WOULD_BLOCK, or a packet the socket could not decode
        c.receiveDatagram(buf[0..@intCast(n)], sys.monotonicNs());
        // Send the ACKs (and what the packet allows to send) right away
        conn.flush();
    }
    const now = sys.monotonicNs();
    if (c.expiry()) |e| if (e <= now) c.onTimeout(now);
    conn.flush();
    conn.updateError();
    return if (c.closed) conn.err else 0;
}

pub export fn scion_quic_wait(conn: *QuicConn, timeout_ms: c_int) callconv(.c) c_int {
    if (conn.isClosed()) return conn.err;
    var wait = scion_quic_timeout(conn);
    if (wait < 0 or (timeout_ms >= 0 and timeout_ms < wait)) wait = timeout_ms;
    var pfd = [_]sys.pollfd{.{ .fd = conn.fd, .events = sys.POLLIN, .revents = 0 }};
    _ = sys.pollFds(&pfd, 1, wait);
    return scion_quic_process(conn);
}

pub export fn scion_quic_is_established(conn: *const QuicConn) callconv(.c) bool {
    const c = conn.conn orelse return false;
    return c.established and !c.closed;
}

pub export fn scion_quic_write(conn: *QuicConn, buf: ?*const anyopaque, len: usize) callconv(.c) isize {
    if (conn.isClosed()) return conn.err;
    const c = &conn.conn.?;
    if (c.fin_requested) return errors.code(error.Generic);
    if (len > 0) c.write(@as([*]const u8, @ptrCast(buf.?))[0..len]) catch return errors.code(error.OutOfMemory);
    conn.flush();
    return if (c.closed) conn.err else @intCast(len);
}

pub export fn scion_quic_shutdown(conn: *QuicConn) callconv(.c) c_int {
    if (conn.isClosed()) return conn.err;
    const c = &conn.conn.?;
    c.fin_requested = true;
    conn.flush();
    return if (c.closed) conn.err else 0;
}

pub export fn scion_quic_read(conn: *QuicConn, buf: ?*anyopaque, len: usize) callconv(.c) isize {
    const c = &(conn.conn orelse return conn.err);
    const out: []u8 = if (len == 0) &.{} else @as([*]u8, @ptrCast(buf.?))[0..len];
    const n = c.read(out) orelse return if (c.closed) conn.err else errors.code(error.WouldBlock);
    // The data left the buffer: let the server send more
    if (!c.closed) conn.flush();
    return @intCast(n);
}

pub export fn scion_quic_close(conn: ?*QuicConn) callconv(.c) void {
    const q = conn orelse return;
    if (q.conn) |*c| {
        if (!c.closed) {
            q.flush();
            c.close();
            q.flush();
        }
    }
    destroy(q);
}

test {
    _ = @import("crypto.zig");
    _ = @import("ranges.zig");
    _ = @import("tls.zig");
    _ = @import("conn.zig");
}
