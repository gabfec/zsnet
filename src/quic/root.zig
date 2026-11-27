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
//! `include/scion/scion_quic.h` (csnet: lib/quic/quic.c). It wraps the Zig API of `connection.zig`: the handle
//! `struct scion_quic_conn *` is a `*Connection`. It is compiled into `libscion.a` with `zig build -Dquic` (one
//! compilation, which shares the cryptography and the certificate code with the library). The QUIC transport is
//! `conn.zig`, the TLS handshake `tls.zig`.

const std = @import("std");
const sys = @import("../sys.zig");
const errors = @import("../error.zig");
const Error = errors.Error;
const Ia = @import("../ia.zig").Ia;
const Network = @import("../control_plane/network.zig").Network;
const sockaddr = @import("../util/sockaddr.zig");
const types = @import("../capi/types.zig");
const policy_capi = @import("../capi/policy.zig");
const connection = @import("connection.zig");

/// `struct scion_quic_conn`
pub const QuicConn = connection.Connection;

/// `struct scion_quic_config`
pub const Config = extern struct {
    alpn: ?[*:0]const u8,
    server_name: ?[*:0]const u8,
    ca_pem: ?[*]const u8,
    ca_pem_len: usize,
    local_addr: ?*const sys.sockaddr,
    local_addrlen: sys.socklen_t,
    policy: ?*const types.ScionPolicy,
    debug: bool,
};

fn code(r: Error!void) c_int {
    return errors.toCode(r);
}

pub export fn scion_quic_connect(
    conn: ?*?*QuicConn,
    network: ?*Network,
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

    const remote = sockaddr.fromRaw(a, addrlen) catch |e| return errors.code(e);
    const local = if (cfg.local_addr) |l| sockaddr.fromRaw(l, cfg.local_addrlen) catch |e| return errors.code(e) else null;
    out.* = QuicConn.connect(net, remote, Ia.fromRaw(ia), .{
        .alpn = std.mem.span(alpn),
        .server_name = if (cfg.server_name) |n| std.mem.span(n) else null,
        .ca_pem = if (cfg.ca_pem) |p| p[0..cfg.ca_pem_len] else null,
        .local_addr = local,
        .policy = if (cfg.policy) |p| policy_capi.adapt(p) else null,
        .debug = cfg.debug,
    }) catch |e| return errors.code(e);
    return 0;
}

pub export fn scion_quic_getfd(conn: *const QuicConn, fd: *c_int) callconv(.c) c_int {
    fd.* = conn.fd();
    return 0;
}

pub export fn scion_quic_timeout(conn: *const QuicConn) callconv(.c) c_int {
    const ms = conn.timeout() orelse return -1;
    return @intCast(ms);
}

pub export fn scion_quic_process(conn: *QuicConn) callconv(.c) c_int {
    return code(conn.process());
}

pub export fn scion_quic_wait(conn: *QuicConn, timeout_ms: c_int) callconv(.c) c_int {
    return code(conn.wait(if (timeout_ms < 0) null else @intCast(timeout_ms)));
}

pub export fn scion_quic_is_established(conn: *const QuicConn) callconv(.c) bool {
    return conn.isEstablished();
}

pub export fn scion_quic_write(conn: *QuicConn, buf: ?*const anyopaque, len: usize) callconv(.c) isize {
    const data: []const u8 = if (len == 0) &.{} else @as([*]const u8, @ptrCast(buf.?))[0..len];
    conn.write(data) catch |e| return errors.code(e);
    return @intCast(len);
}

pub export fn scion_quic_shutdown(conn: *QuicConn) callconv(.c) c_int {
    return code(conn.shutdown());
}

pub export fn scion_quic_read(conn: *QuicConn, buf: ?*anyopaque, len: usize) callconv(.c) isize {
    const out: []u8 = if (len == 0) &.{} else @as([*]u8, @ptrCast(buf.?))[0..len];
    const n = conn.read(out) catch |e| return errors.code(e);
    return @intCast(n);
}

pub export fn scion_quic_close(conn: ?*QuicConn) callconv(.c) void {
    if (conn) |c| c.close();
}

test {
    _ = @import("connection.zig");
    _ = @import("crypto.zig");
    _ = @import("ranges.zig");
    _ = @import("tls.zig");
    _ = @import("conn.zig");
}
