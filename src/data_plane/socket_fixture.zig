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

//! The fixture of the socket tests (csnet: tests/unit/data_plane/socket_fixture.c). The tests only use loopback sockets
//! in the local AS. A path within the local AS is empty, so it is created without a control service and packets go
//! straight to the destination address. The tests run on the host only, so they may use `std.c` for the few socket
//! options that `sys.zig` does not offer.

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const Ia = @import("../ia.zig").Ia;
const addr = @import("../addr.zig");
const SocketAddr = addr.SocketAddr;
const sockaddr = @import("../util/sockaddr.zig");
const Network = @import("../control_plane/network.zig").Network;
const topology = @import("../control_plane/topology.zig");
const Topology = topology.Topology;
const BorderRouter = topology.BorderRouter;
const socket = @import("socket.zig");
const Socket = socket.Socket;

const gpa = sys.allocator;

/// A topology of the AS 1-ff00:0:110 with the given border routers (`ifids` are copied) and one reference.
pub fn topologyWithBorderRouters(comptime routers: []const struct { ifid: u64, addr: SocketAddr }) *Topology {
    const t = gpa.create(Topology) catch @panic("out of memory");
    const brs = gpa.alloc(BorderRouter, routers.len) catch @panic("out of memory");
    inline for (routers, brs) |r, *br| {
        br.* = .{ .ifids = gpa.dupe(u64, &.{r.ifid}) catch @panic("out of memory"), .addr = r.addr };
    }
    t.* = .{
        .ia = Ia.parse("1-ff00:0:110") catch unreachable,
        .local_core = false,
        .cs_addr = loopbackAddr(30252),
        .local_addr_family = .inet,
        .border_routers = brs,
        .control_plane = &@import("../control_plane/control_service/control_service.zig").api,
    };
    return t;
}

pub const Fixture = struct {
    topology: *Topology,
    network: Network,

    pub fn init() Fixture {
        // The socket determines its source address by connecting to a border router.
        const t = topologyWithBorderRouters(&.{.{ .ifid = 1, .addr = loopbackAddr(30042) }});
        return .{ .topology = t, .network = Network.init(t) };
    }

    pub fn deinit(self: *Fixture) void {
        self.network.deinit();
        self.topology.release();
    }

    pub fn ia(self: *const Fixture) Ia {
        return self.topology.ia;
    }

    pub fn open(self: *const Fixture, sock_type: c_int, protocol: c_int) *Socket {
        return Socket.create(sys.AF_INET, sock_type, protocol, &self.network) catch |e| std.debug.panic("socket: {s}", .{@errorName(e)});
    }

    pub fn udp(self: *const Fixture) *Socket {
        return self.open(socket.SOCK_DGRAM, 17);
    }

    pub fn scmp(self: *const Fixture) *Socket {
        return self.open(socket.SOCK_RAW, 202);
    }

    /// A UDP socket bound to an ephemeral loopback port.
    pub fn boundUdp(self: *const Fixture) *Socket {
        const sock = self.udp();
        bindLoopback(sock);
        return sock;
    }
};

pub fn loopbackAddr(port: u16) SocketAddr {
    return .{ .ip = .{ .v4 = .{ 127, 0, 0, 1 } }, .port = port };
}

/// Binds the socket to an ephemeral loopback port.
pub fn bindLoopback(sock: *Socket) void {
    sock.bind(loopbackAddr(0)) catch |e| std.debug.panic("bind: {s}", .{@errorName(e)});
}

/// The address a bound socket is bound to.
pub fn boundAddress(sock: *const Socket) SocketAddr {
    return sock.localAddr() catch |e| std.debug.panic("localAddr: {s}", .{@errorName(e)});
}

pub fn setReceiveTimeout(sock: *Socket, milliseconds: u32) void {
    const tv: sys.timeval = .{ .sec = @intCast(milliseconds / 1000), .usec = @intCast((milliseconds % 1000) * 1000) };
    sock.setOpt(sys.SOL_SOCKET, std.c.SO.RCVTIMEO, std.mem.asBytes(&tv)) catch |e| std.debug.panic("SO_RCVTIMEO: {s}", .{@errorName(e)});
}

pub fn sendTo(sock: *Socket, data: []const u8, to: SocketAddr, ia: Ia) Error!usize {
    return sock.sendMsg(data, .{ .addr = to }, ia, null, 0);
}

/// Receives one packet into `buf`.
pub fn recv(sock: *Socket, buf: []u8, flags: c_int) Error!socket.RecvMsg {
    return recvPath(sock, buf, flags, null);
}

/// Receives one packet into `buf` and stores the path it took in `path`.
pub fn recvPath(sock: *Socket, buf: []u8, flags: c_int, path: ?*@import("path.zig").Path) Error!socket.RecvMsg {
    const iov = [_]sys.iovec{.{ .base = buf.ptr, .len = buf.len }};
    return sock.recvMsg(&iov, null, flags, path);
}

/// Receives one packet; returns the message.
pub fn recvOk(sock: *Socket, buf: []u8) socket.RecvMsg {
    return recv(sock, buf, 0) catch |e| std.debug.panic("recv: {s}", .{@errorName(e)});
}

/// A buffer with the alignment of a control message header.
pub const ControlBuffer = struct {
    bytes: [256]u8 align(8) = @splat(0),
};

/// The kernel enables the software receive timestamps in the background when the first socket asks for them. A packet
/// that arrives right after the socket option is set may not get a timestamp, so wait a bit.
pub fn waitForKernelTimestamping() void {
    sys.sleepMs(50);
}

/// Sends raw bytes to `to` from a new underlying socket, as any host that can reach the port could.
pub fn injectPacket(to: SocketAddr, packet: []const u8) !void {
    const fd = sys.socketFd(sys.AF_INET, sys.SOCK_DGRAM, 0);
    try std.testing.expect(fd != -1);
    defer _ = sys.closeFd(fd);
    const raw = sockaddr.toRaw(to);
    try std.testing.expectEqual(@as(isize, @intCast(packet.len)), sys.sendtoFd(fd, packet.ptr, packet.len, 0, raw.ptr(), raw.len));
}
