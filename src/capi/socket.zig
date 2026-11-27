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

//! C API: sockets. Owner: SOCKET.
//!
//! Exports (include/scion/scion.h): scion_socket, scion_bind, scion_connect, scion_send, scion_sendto,
//! scion_sendmsg, scion_recv, scion_recvfrom, scion_recvmsg, scion_close, scion_getsockopt, scion_setsockopt,
//! scion_getsockname, scion_getsockfd, scion_setsockpolicy, scion_setsockselector, scion_setsockerrhandler
//!
//! `struct scion_socket *` is a `*Socket`. `scion_setsockpolicy` & co. copy the C struct they are given (function and
//! context) into the socket, like csnet does, see `capi/policy.zig`, `capi/selector.zig` and `capi/scmp.zig`.

const std = @import("std");
const sys = @import("../sys.zig");
const errors = @import("../error.zig");
const Error = errors.Error;
const Ia = @import("../ia.zig").Ia;
const types = @import("types.zig");
const sockaddr = @import("../util/sockaddr.zig");
const Network = @import("../control_plane/network.zig").Network;
const PathCollection = @import("../common/path_collection.zig").PathCollection;
const PathPolicy = @import("../control_plane/policy.zig").PathPolicy;
const Path = @import("../data_plane/path.zig").Path;
const socket = @import("../data_plane/socket.zig");
const Socket = socket.Socket;
const selector_capi = @import("selector.zig");
const scmp_capi = @import("scmp.zig");

const gpa = sys.allocator;

fn code(r: Error!void) c_int {
    return errors.toCode(r);
}

fn codeSize(r: Error!usize) isize {
    const n = r catch |e| return errors.code(e);
    return @intCast(n);
}

fn errSize(e: Error) isize {
    return errors.code(e);
}

export fn scion_socket(
    scion_sock: *?*Socket,
    addr_family: c_int,
    sock_type: c_int,
    protocol: c_int,
    network: ?*const Network,
) callconv(.c) c_int {
    const sock = Socket.create(addr_family, sock_type, protocol, network) catch |e| return errors.code(e);
    scion_sock.* = sock;
    return 0;
}

export fn scion_bind(scion_sock: *Socket, addr: *const sys.sockaddr, addrlen: sys.socklen_t) callconv(.c) c_int {
    if (scion_sock.is_bound) return errors.code(error.AlreadyBound);
    const family: c_int = addr.family;
    if (family != sys.AF_INET and family != sys.AF_INET6) return errors.code(error.AddrFamilyUnknown);
    if (family != scion_sock.local_addr_family.toRaw()) return errors.code(error.AddrFamilyMismatch);
    const a = sockaddr.fromRaw(addr, addrlen) catch |e| return errors.code(e);
    return code(scion_sock.bind(a));
}

export fn scion_connect(scion_sock: *Socket, addr: *const sys.sockaddr, addrlen: sys.socklen_t, ia: u64) callconv(.c) c_int {
    if (scion_sock.network == null) return errors.code(error.NetworkUnknown);
    const a = sockaddr.fromRaw(addr, addrlen) catch |e| return errors.code(e);
    return code(scion_sock.connect(a, Ia.fromRaw(ia)));
}

export fn scion_send(scion_sock: *Socket, buf: ?*const anyopaque, size: usize, flags: c_int) callconv(.c) isize {
    if (scion_sock.network == null) return errSize(error.NetworkUnknown);
    return scion_sendto(scion_sock, buf, size, flags, null, 0, 0, null);
}

fn destOf(name: ?*const sys.sockaddr, namelen: sys.socklen_t) socket.Dest {
    return if (name) |n|
        (if (sockaddr.fromRaw(n, namelen)) |a| .{ .addr = a } else |_| .invalid)
    else
        .connected;
}

export fn scion_sendto(
    scion_sock: *Socket,
    buf: ?*const anyopaque,
    size: usize,
    flags: c_int,
    dst_addr: ?*const sys.sockaddr,
    addrlen: sys.socklen_t,
    dst_ia: u64,
    path: ?*Path,
) callconv(.c) isize {
    const iov = [_]sys.iovec_const{.{ .base = if (size == 0) "" else @ptrCast(buf.?), .len = size }};
    return codeSize(scion_sock.sendMsgV(&iov, destOf(dst_addr, addrlen), Ia.fromRaw(dst_ia), path, flags));
}

export fn scion_sendmsg(scion_sock: *Socket, msg: *const sys.msghdr, flags: c_int, dst_ia: u64, path: ?*Path) callconv(.c) isize {
    if (msg.control != null and msg.controllen > 0) return errSize(error.ControlMsgNotImplemented);

    const name: ?*const sys.sockaddr = if (msg.name) |n| n else null;
    // The buffers are sent from where they are, nothing is copied
    const iov: []const sys.iovec_const = if (msg.iovlen == 0) &.{} else @as([*]const sys.iovec_const, @ptrCast(msg.iov))[0..@intCast(msg.iovlen)];
    return codeSize(scion_sock.sendMsgV(iov, destOf(name, msg.namelen), Ia.fromRaw(dst_ia), path, flags));
}

export fn scion_recv(scion_sock: *Socket, buf: ?*anyopaque, size: usize, flags: c_int) callconv(.c) isize {
    return scion_recvfrom(scion_sock, buf, size, flags, null, null, null, null);
}

export fn scion_recvfrom(
    scion_sock: *Socket,
    buf: ?*anyopaque,
    size: usize,
    flags: c_int,
    src_addr: ?*sys.sockaddr,
    addrlen: ?*sys.socklen_t,
    src_ia: ?*u64,
    path: ?*Path,
) callconv(.c) isize {
    var iov: sys.iovec = .{ .base = @ptrCast(buf.?), .len = size };
    var msg = std.mem.zeroes(sys.msghdr);
    msg.name = src_addr;
    if (src_addr != null) msg.namelen = addrlen.?.*;
    msg.iov = @ptrCast(&iov);
    msg.iovlen = 1;

    const ret = scion_recvmsg(scion_sock, &msg, flags, src_ia, path);
    if (ret >= 0) {
        if (addrlen) |l| l.* = msg.namelen;
    }
    return ret;
}

export fn scion_recvmsg(scion_sock: *Socket, msg: *sys.msghdr, flags: c_int, src_ia: ?*u64, path: ?*Path) callconv(.c) isize {
    Socket.checkRecvFlags(flags) catch |e| return errSize(e);
    if (flags & sys.MSG_ERRQUEUE != 0) return codeSize(scion_sock.recvErrorQueueRaw(msg, flags));

    const bufs: []const sys.iovec = if (msg.iovlen == 0) &.{} else msg.iov[0..@intCast(msg.iovlen)];
    const control: ?[]u8 = if (msg.control) |c| @as([*]u8, @ptrCast(c))[0..@intCast(msg.controllen)] else null;

    // The path the packet took is stored in the path of the caller (scion_path_create), its buffer is reused
    const received = scion_sock.recvMsg(bufs, control, flags, path) catch |e| return errSize(e);

    msg.flags = @intCast(received.msg_flags);
    msg.controllen = @intCast(received.controllen);

    if (msg.name) |name| {
        sockaddr.copyOut(received.src, @ptrCast(@alignCast(name)), &msg.namelen) catch |e| return errSize(e);
    }

    if (src_ia) |p| p.* = received.src_ia.raw();
    return @intCast(received.len);
}

export fn scion_close(scion_sock: *Socket) callconv(.c) c_int {
    scion_sock.destroy();
    return 0;
}

export fn scion_getsockopt(scion_sock: *const Socket, level: c_int, optname: c_int, optval: ?*anyopaque, optlen: *sys.socklen_t) callconv(.c) c_int {
    const value: []u8 = if (optlen.* == 0) &.{} else @as([*]u8, @ptrCast(optval.?))[0..optlen.*];
    const n = scion_sock.getOpt(level, optname, value) catch |e| return errors.code(e);
    optlen.* = @intCast(n);
    return 0;
}

export fn scion_setsockopt(scion_sock: *Socket, level: c_int, optname: c_int, optval: ?*const anyopaque, optlen: sys.socklen_t) callconv(.c) c_int {
    const value: []const u8 = if (optlen == 0) &.{} else @as([*]const u8, @ptrCast(optval.?))[0..optlen];
    return code(scion_sock.setOpt(level, optname, value));
}

export fn scion_getsockname(scion_sock: *const Socket, addr: ?*sys.sockaddr, addrlen: ?*sys.socklen_t, ia: ?*u64) callconv(.c) c_int {
    if (!scion_sock.is_bound) return errors.code(error.NotBound);

    if (addr) |out| {
        const src = scion_sock.localAddr() catch |e| return errors.code(e);
        sockaddr.copyOut(src, out, addrlen.?) catch |e| return errors.code(e);
    }

    if (ia) |out| {
        const i = scion_sock.localIa() catch |e| return errors.code(e);
        out.* = i.raw();
    }
    return 0;
}

export fn scion_getsockfd(scion_sock: *const Socket, fd: *c_int) callconv(.c) c_int {
    fd.* = scion_sock.fd;
    return 0;
}

fn callCPolicy(ctx: ?*anyopaque, paths: *PathCollection) void {
    const c: *const types.ScionPolicy = @ptrCast(@alignCast(ctx.?));
    if (c.func) |f| f(paths, c.ctx);
}

export fn scion_setsockpolicy(scion_sock: *Socket, policy: *const types.ScionPolicy) callconv(.c) c_int {
    // The socket keeps a copy of the C struct, like csnet
    scion_sock.c_policy = policy.*;
    return code(scion_sock.setPolicy(.{ .ctx = &scion_sock.c_policy, .func = callCPolicy }));
}

export fn scion_setsockselector(scion_sock: *Socket, selector: *const types.ScionSelector) callconv(.c) c_int {
    scion_sock.c_selector = selector.*;
    scion_sock.setSelector(selector_capi.adapt(&scion_sock.c_selector));
    return 0;
}

export fn scion_setsockerrhandler(scion_sock: *Socket, handler: *const types.ScionScmpErrorHandler) callconv(.c) c_int {
    scion_sock.c_error_handler = handler.*;
    scion_sock.setScmpErrorHandler(scmp_capi.adaptHandler(&scion_sock.c_error_handler));
    return 0;
}

// ---------------------------------------------------------------------------------------------------------------
// Tests: the C functions of the socket API, called the way a C program does (csnet: test_socket.c; rsnet: ffi/socket.rs)

const testing = std.testing;
const fx = @import("../data_plane/socket_fixture.zig");
const scmp = @import("../data_plane/scmp.zig");
const timestamp = @import("../data_plane/timestamp.zig");

fn open(f: *const fx.Fixture) *Socket {
    var sock: ?*Socket = null;
    testing.expectEqual(0, scion_socket(&sock, sys.AF_INET, socket.SOCK_DGRAM, 17, &f.network)) catch @panic("scion_socket");
    return sock.?;
}

/// The C address of a loopback address with the given port, and its length.
fn cLoopback(port: u16) sockaddr.Raw {
    return sockaddr.toRaw(fx.loopbackAddr(port));
}

fn bindC(sock: *Socket) c_int {
    const raw = cLoopback(0);
    return scion_bind(sock, raw.ptr(), raw.len);
}

test "ffi_socket_creation_errors" {
    var f = fx.Fixture.init();
    defer f.deinit();
    var sock: ?*Socket = null;
    try testing.expectEqual(errors.code(error.NetworkAddrFamilyMismatch), scion_socket(&sock, sys.AF_INET6, socket.SOCK_DGRAM, 17, &f.network));
    try testing.expectEqual(errors.code(error.AddrFamilyUnknown), scion_socket(&sock, 12345, socket.SOCK_DGRAM, 17, null));
}

test "ffi_bind_getsockname_and_options" {
    var f = fx.Fixture.init();
    defer f.deinit();
    const sock = open(&f);

    var storage = std.mem.zeroes(sys.sockaddr_storage);
    var len: sys.socklen_t = @sizeOf(sys.sockaddr_in);
    try testing.expectEqual(errors.code(error.NotBound), scion_getsockname(sock, @ptrCast(&storage), &len, null));

    try testing.expectEqual(0, bindC(sock));
    try testing.expectEqual(errors.code(error.AlreadyBound), bindC(sock));

    try testing.expectEqual(0, scion_getsockname(sock, @ptrCast(&storage), &len, null));
    try testing.expectEqual(@sizeOf(sys.sockaddr_in), len);
    const bound = try sockaddr.fromRaw(@ptrCast(&storage), len);
    try testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, &bound.ip.v4);
    try testing.expect(bound.port != 0);

    var ia: u64 = 0;
    try testing.expectEqual(0, scion_getsockname(sock, null, null, &ia));
    try testing.expectEqual(try Ia.parse("1-ff00:0:110"), Ia.fromRaw(ia));

    len = 1;
    try testing.expectEqual(errors.code(error.AddrBufTooSmall), scion_getsockname(sock, @ptrCast(&storage), &len, null));

    // The debug option is handled by the library itself.
    var debug: bool = true;
    var optlen: sys.socklen_t = @sizeOf(bool);
    try testing.expectEqual(0, scion_getsockopt(sock, sys.SOL_SOCKET, socket.SCION_SO_DEBUG, &debug, &optlen));
    try testing.expect(!debug);
    debug = true;
    try testing.expectEqual(0, scion_setsockopt(sock, sys.SOL_SOCKET, socket.SCION_SO_DEBUG, &debug, 1));
    debug = false;
    try testing.expectEqual(0, scion_getsockopt(sock, sys.SOL_SOCKET, socket.SCION_SO_DEBUG, &debug, &optlen));
    try testing.expect(debug);
    optlen = 0;
    try testing.expectEqual(errors.code(error.BufTooSmall), scion_getsockopt(sock, sys.SOL_SOCKET, socket.SCION_SO_DEBUG, &debug, &optlen));

    var fd: c_int = -1;
    try testing.expectEqual(0, scion_getsockfd(sock, &fd));
    try testing.expect(fd >= 0);

    try testing.expectEqual(0, scion_close(sock));
}

test "ffi_bind_errors" {
    var f = fx.Fixture.init();
    defer f.deinit();
    const sock = open(&f);

    const raw6 = sockaddr.toRaw(.{ .ip = .{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } }, .port = 0 });
    try testing.expectEqual(errors.code(error.AddrFamilyMismatch), scion_bind(sock, raw6.ptr(), raw6.len));

    var unknown = std.mem.zeroes(sys.sockaddr);
    unknown.family = 1; // AF_UNIX
    try testing.expectEqual(errors.code(error.AddrFamilyUnknown), scion_bind(sock, &unknown, @sizeOf(sys.sockaddr)));
    _ = scion_close(sock);
}

test "ffi_send_control_message" {
    var f = fx.Fixture.init();
    defer f.deinit();
    const sock = open(&f);
    try testing.expectEqual(0, bindC(sock));

    // The control messages of the underlying socket have no meaning for a SCION socket.
    var control: [32]u8 align(8) = @splat(0);
    var data = [_]u8{'x'};
    var iov: sys.iovec = .{ .base = &data, .len = 1 };
    const dst = cLoopback(30000);
    var msg = std.mem.zeroes(sys.msghdr);
    msg.name = @constCast(dst.ptr());
    msg.namelen = dst.len;
    msg.iov = @ptrCast(&iov);
    msg.iovlen = 1;
    msg.control = &control;
    msg.controllen = 24;
    try testing.expectEqual(@as(isize, errors.code(error.ControlMsgNotImplemented)), scion_sendmsg(sock, &msg, 0, 0, null));
    _ = scion_close(sock);
}

test "ffi_sendmsg_gathers_several_buffers" {
    var f = fx.Fixture.init();
    defer f.deinit();
    const sender = open(&f);
    defer _ = scion_close(sender);
    const receiver = open(&f);
    defer _ = scion_close(receiver);
    try testing.expectEqual(0, bindC(sender));
    try testing.expectEqual(0, bindC(receiver));
    var timeout: sys.timeval = .{ .sec = 1, .usec = 0 };
    try testing.expectEqual(0, scion_setsockopt(receiver, sys.SOL_SOCKET, std.c.SO.RCVTIMEO, &timeout, @sizeOf(sys.timeval)));

    var storage = std.mem.zeroes(sys.sockaddr_storage);
    var len: sys.socklen_t = @sizeOf(sys.sockaddr_storage);
    try testing.expectEqual(0, scion_getsockname(receiver, @ptrCast(&storage), &len, null));

    var a = "he".*;
    var b = "llo".*;
    var iov = [_]sys.iovec{ .{ .base = &a, .len = a.len }, .{ .base = &b, .len = b.len } };
    var msg = std.mem.zeroes(sys.msghdr);
    msg.name = @ptrCast(&storage);
    msg.namelen = len;
    msg.iov = &iov;
    msg.iovlen = 2;
    try testing.expectEqual(5, scion_sendmsg(sender, &msg, 0, f.ia().raw(), null));

    var buf: [16]u8 = undefined;
    try testing.expectEqual(5, scion_recv(receiver, &buf, buf.len, 0));
    try testing.expectEqualStrings("hello", buf[0..5]);
}

test "ffi_udp_round_trip_with_small_address_buffer" {
    var f = fx.Fixture.init();
    defer f.deinit();
    const sender = open(&f);
    defer _ = scion_close(sender);
    const receiver = open(&f);
    defer _ = scion_close(receiver);
    try testing.expectEqual(0, bindC(sender));
    try testing.expectEqual(0, bindC(receiver));

    var receiver_addr = std.mem.zeroes(sys.sockaddr_storage);
    var len: sys.socklen_t = @sizeOf(sys.sockaddr_in);
    try testing.expectEqual(0, scion_getsockname(receiver, @ptrCast(&receiver_addr), &len, null));
    const ia = f.ia().raw();

    var timeout: sys.timeval = .{ .sec = 1, .usec = 0 };
    try testing.expectEqual(0, scion_setsockopt(receiver, sys.SOL_SOCKET, std.c.SO.RCVTIMEO, &timeout, @sizeOf(sys.timeval)));

    try testing.expectEqual(5, scion_sendto(sender, "hello", 5, 0, @ptrCast(&receiver_addr), len, ia, null));

    var buf: [16]u8 = undefined;
    var from = std.mem.zeroes(sys.sockaddr_storage);
    var from_len: sys.socklen_t = 1;
    try testing.expectEqual(@as(isize, errors.code(error.AddrBufTooSmall)), scion_recvfrom(receiver, &buf, buf.len, 0, @ptrCast(&from), &from_len, null, null));

    try testing.expectEqual(5, scion_sendto(sender, "hello", 5, 0, @ptrCast(&receiver_addr), len, ia, null));
    var from_ia: u64 = 0;
    var path: ?*Path = null;
    try testing.expectEqual(0, @import("path.zig").scion_path_create(&path));
    defer @import("path.zig").scion_path_free(path);
    from_len = @sizeOf(sys.sockaddr_in);
    try testing.expectEqual(5, scion_recvfrom(receiver, &buf, buf.len, 0, @ptrCast(&from), &from_len, &from_ia, path));
    try testing.expectEqualStrings("hello", buf[0..5]);
    try testing.expectEqual(ia, from_ia);
    try testing.expectEqual(@sizeOf(sys.sockaddr_in), from_len);
    try testing.expectEqual(@import("../data_plane/path.zig").PathType.empty, path.?.path_type);
}

fn countPolicy(_: *PathCollection, ctx: ?*anyopaque) callconv(.c) void {
    const n: *usize = @ptrCast(@alignCast(ctx.?));
    n.* += 1;
}

fn firstOf(paths: *PathCollection, _: ?*const Path, ctx: ?*anyopaque) callconv(.c) ?*Path {
    const n: *usize = @ptrCast(@alignCast(ctx.?));
    n.* += 1;
    return paths.first();
}

fn countError(e: *const types.ScionScmpError, ctx: ?*anyopaque) callconv(.c) void {
    const n: *usize = @ptrCast(@alignCast(ctx.?));
    if (e.type == 1) n.* += 1;
}

test "ffi_policy_selector_and_error_handler_are_copied" {
    var f = fx.Fixture.init();
    defer f.deinit();
    const client = open(&f);
    defer _ = scion_close(client);
    const server = f.boundUdp();
    defer server.destroy();
    const server_addr = fx.boundAddress(server);
    var generator = f.scmp();
    defer generator.destroy();
    fx.bindLoopback(generator);

    var policy_calls: usize = 0;
    var selector_calls: usize = 0;
    var error_calls: usize = 0;
    {
        // The structs go out of scope: the socket keeps copies
        const policy: types.ScionPolicy = .{ .func = countPolicy, .ctx = &policy_calls };
        try testing.expectEqual(0, scion_setsockpolicy(client, &policy));
        const selector: types.ScionSelector = .{ .func = firstOf, .ctx = &selector_calls };
        try testing.expectEqual(0, scion_setsockselector(client, &selector));
        const handler: types.ScionScmpErrorHandler = .{ .func = countError, .ctx = &error_calls };
        try testing.expectEqual(0, scion_setsockerrhandler(client, &handler));
    }

    const raw = sockaddr.toRaw(server_addr);
    try testing.expectEqual(0, scion_connect(client, raw.ptr(), raw.len, f.ia().raw()));
    try testing.expectEqual(1, policy_calls);
    try testing.expectEqual(3, scion_send(client, "abc", 3, 0));
    try testing.expectEqual(1, selector_calls);

    // An SCMP error reaches the C handler
    const client_addr = fx.boundAddress(&sockFromHandle(client));
    const err = [_]u8{ 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    try testing.expectEqual(err.len, try fx.sendTo(generator, &err, client_addr, f.ia()));
    fx.setReceiveTimeout(client, 100);
    var buf: [8]u8 = undefined;
    try testing.expectEqual(@as(isize, errors.code(error.WouldBlock)), scion_recv(client, &buf, buf.len, 0));
    try testing.expectEqual(1, error_calls);

    // The policy of a connected socket is applied again when it is replaced
    const policy2: types.ScionPolicy = .{ .func = countPolicy, .ctx = &policy_calls };
    try testing.expectEqual(0, scion_setsockpolicy(client, &policy2));
    try testing.expectEqual(2, policy_calls);
}

fn sockFromHandle(s: *Socket) Socket {
    return s.*;
}
