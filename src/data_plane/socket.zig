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

//! The SCION socket (csnet: lib/data_plane/socket.c): a UDP socket of the platform that sends and receives SCION
//! packets through the border router of the local AS, with path selection and SCMP handling.

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const Ia = @import("../ia.zig").Ia;
const addr = @import("../addr.zig");
const AddrFamily = addr.AddrFamily;
const SocketAddr = addr.SocketAddr;
const Network = @import("../control_plane/network.zig").Network;
const Path = @import("path.zig").Path;
const PathCollection = @import("../common/path_collection.zig").PathCollection;
const PathPolicy = @import("../control_plane/policy.zig").PathPolicy;
const PathSelector = @import("selector.zig").PathSelector;
const ScmpErrorHandler = @import("scmp.zig").ScmpErrorHandler;
const timestamp = @import("timestamp.zig");
const TimestampState = timestamp.TimestampState;
const policy_mod = @import("../control_plane/policy.zig");
const path_fetch = @import("../control_plane/path_fetch.zig");
const INTERFACE_ANY = @import("../control_plane/topology.zig").INTERFACE_ANY;
const selector_mod = @import("selector.zig");
const scmp = @import("scmp.zig");
const underlay = @import("underlay.zig");
const sockaddr = @import("../util/sockaddr.zig");
const packet_mod = @import("packet.zig");
const Packet = packet_mod.Packet;
const udp_mod = @import("udp.zig");
const Checksum = @import("checksum.zig").Checksum;
const PathCache = @import("path_cache.zig").PathCache;
const capi_types = @import("../capi/types.zig");

const gpa = sys.allocator;

const IMPLEMENTED_SEND_FLAGS: c_int = sys.MSG_CONFIRM | sys.MSG_DONTWAIT | sys.MSG_MORE;
const IMPLEMENTED_RECV_FLAGS: c_int = sys.MSG_DONTWAIT | sys.MSG_PEEK | sys.MSG_ERRQUEUE;
const PATH_EXPIRATION_THRESHOLD_IN_SECONDS: i64 = 60;
const SOCK_TYPE_MASK: c_int = 0xF;

/// `SCION_IOV_MAX`: the maximum number of buffers of a message that is sent or received.
pub const IOV_MAX = 64;

/// The maximum length of a SCION packet with an SCMP message, so an SCMP error is received whole in a buffer of it.
/// https://github.com/scionproto/scion/blob/1774186e80e43118a2f9a3f7e989d4af3479a937/pkg/slayers/scmp.go#L39
const RECV_HEAD_LEN = 1232;

comptime {
    // The headers must fit in the head buffer
    std.debug.assert(RECV_HEAD_LEN >= packet_mod.MAX_HDR_LEN + udp_mod.UDP_HDR_LEN);
}

/// `SCION_SO_DEBUG`
pub const SCION_SO_DEBUG: c_int = 200;

/// The socket types: `SOCK_DGRAM` (UDP) or `SOCK_RAW` (SCMP), which may be ORed with OS flags like SOCK_NONBLOCK.
pub const SOCK_DGRAM: c_int = sys.SOCK_DGRAM;
pub const SOCK_RAW: c_int = sys.SOCK_RAW;

/// The protocols SCION supports (`enum scion_proto`).
pub const Proto = enum(u8) {
    udp = 17,
    scmp = 202,

    pub fn fromRaw(raw: c_int) ?Proto {
        return switch (raw) {
            17 => .udp,
            202 => .scmp,
            else => null,
        };
    }
};

/// Where a message is sent to.
pub const Dest = union(enum) {
    /// The destination the socket is connected to.
    connected,
    /// An explicit destination host (the destination IA is passed separately).
    addr: SocketAddr,
    /// A destination address of an unsupported kind (for the C API: an unknown family or a wrong length).
    invalid,
};

/// A received message.
pub const RecvMsg = struct {
    /// The number of bytes received (written into the buffers).
    len: usize,
    /// The address of the sender host (the port is 0 for SCMP).
    src: SocketAddr,
    src_ia: Ia,
    /// The `msg_flags` the system returned, with MSG_TRUNC if the data did not fit into the buffers.
    msg_flags: c_int,
    /// The number of bytes of the control buffer that are used.
    controllen: usize,
};

/// A SCION socket. The C handle `struct scion_socket *` is a `*Socket` allocated with `sys.allocator`.
pub const Socket = struct {
    fd: c_int,
    // Zig has no private fields: only `fd` and `timestamps` are used by `timestamp.zig`, the owner of this module may
    // change the other fields.
    local_addr_family: AddrFamily,
    sock_type: c_int,
    protocol: Proto,
    network: ?Network,
    src_port: u16 = 0,
    src_ip: ?addr.Ip = null,
    dst_addr: ?SocketAddr = null,
    dst_ia: Ia = Ia.fromRaw(0),
    paths: ?PathCollection = null,
    policy: ?PathPolicy = null,
    selector: PathSelector,
    current_path: ?*Path = null,
    /// The paths to the destinations that the socket is not connected to.
    path_cache: PathCache = .{},
    scmp_error_handler: ?ScmpErrorHandler = null,
    is_bound: bool = false,
    is_connected: bool = false,
    debug: bool = false,
    timestamps: TimestampState = .{},
    /// The copies of the C structs that `scion_setsockpolicy`, `scion_setsockselector` and `scion_setsockerrhandler`
    /// were given (csnet copies them as well): the adapted `policy`, `selector` and `scmp_error_handler` point to them.
    c_policy: capi_types.ScionPolicy = .{ .func = null, .ctx = null },
    c_selector: capi_types.ScionSelector = .{ .func = null, .ctx = null },
    c_error_handler: capi_types.ScionScmpErrorHandler = .{ .func = null, .ctx = null },

    /// Creates a socket. `addr_family` is AF_INET or AF_INET6, `protocol` 17 or 202; without a `network` the socket is
    /// in networkless mode: it cannot connect, must be bound before sending and always needs an explicit path. The
    /// network is copied (`Network.init`).
    pub fn create(addr_family: c_int, sock_type: c_int, protocol: c_int, network: ?*const Network) Error!*Socket {
        if (network) |n| {
            if (n.localAddrFamily().toRaw() != addr_family) return error.NetworkAddrFamilyMismatch;
        }
        const local_addr_family = try AddrFamily.fromRaw(addr_family);

        // Get rid of the flags
        const socket_type = sock_type & SOCK_TYPE_MASK;
        if (socket_type == SOCK_DGRAM) {
            // DGRAM sockets must have protocol UDP
            if (protocol != @backingInt(Proto.udp)) return error.ProtoIncompatible;
        } else if (socket_type != SOCK_RAW) {
            // RAW: any protocol is allowed
            return error.SockTypeUnknown;
        }

        // Add original flags to datagram socket
        const underlying_socket_type = SOCK_DGRAM | (sock_type & ~SOCK_TYPE_MASK);

        const proto = Proto.fromRaw(protocol) orelse return error.ProtoUnknown;

        const fd = sys.socketFd(addr_family, underlying_socket_type, 0);
        if (fd == -1) {
            const e = sys.errno();
            sys.eprint("ERROR: encountered an unexpected error when creating the socket ({s}, code {d})\n", .{ sys.strerrorText(e), e });
            return error.Generic;
        }

        const self = gpa.create(Socket) catch {
            _ = sys.closeFd(fd);
            return error.OutOfMemory;
        };
        self.* = .{
            .fd = fd,
            .local_addr_family = local_addr_family,
            .sock_type = sock_type,
            .protocol = proto,
            .network = if (network) |n| n.clone() else null,
            .policy = policy_mod.least_hops,
            .selector = selector_mod.default_selector,
        };
        // From here on, `destroy` closes the descriptor if creating the socket fails.
        errdefer self.destroy();

        if (self.network) |net| {
            // get arbitrary border router
            const probe_underlay = try net.topology.nextUnderlayHop(INTERFACE_ANY);
            // determine the source address by connecting to the border router
            const src_addr = try underlay.probe(probe_underlay);
            self.setSourceAddress(src_addr, false);
        }

        return self;
    }

    /// Creates a UDP socket (`.udp`) or an SCMP socket (`.scmp`, a raw socket) of the address family, see `create`.
    pub fn open(family: AddrFamily, protocol: Proto, network: ?*const Network) Error!*Socket {
        const sock_type = switch (protocol) {
            .udp => SOCK_DGRAM,
            .scmp => SOCK_RAW,
        };
        return create(family.toRaw(), sock_type, @backingInt(protocol), network);
    }

    /// Closes the file descriptor and frees everything, including the socket itself.
    pub fn destroy(self: *Socket) void {
        if (self.fd >= 0) {
            // We can ignore errors here because the file descriptor is closed for sure
            _ = sys.closeFd(self.fd);
            self.fd = -1;
        }
        if (self.paths) |*p| p.deinit();
        self.path_cache.clear();
        if (self.network) |*n| n.deinit();
        gpa.destroy(self);
    }

    fn setSourceAddress(self: *Socket, a: SocketAddr, with_port: bool) void {
        if (with_port) self.src_port = a.port;
        // Only set the address if it is not the wildcard address
        if (!isUnspecified(a.ip)) self.src_ip = a.ip;
    }

    fn getSourceAddress(self: *const Socket) Error!SocketAddr {
        const ip = self.src_ip orelse return error.SrcAddrUnknown;
        return .{ .ip = ip, .port = self.src_port };
    }

    fn bindIfUnbound(self: *Socket) Error!void {
        if (self.is_bound) return;
        if (self.network == null) return error.NetworkUnknown;
        return self.bind(.{ .ip = self.local_addr_family.unspecified(), .port = 0 });
    }

    /// Fetches the paths to `dst_ia` and applies the policy.
    fn fetchPaths(self: *Socket, dst_ia: Ia) Error!PathCollection {
        const network = &(self.network orelse return error.NetworkUnknown);
        var paths = try path_fetch.fetch(network, dst_ia, if (self.debug) path_fetch.FETCH_OPT_DEBUG else 0);
        (self.policy orelse policy_mod.least_hops).apply(&paths);
        return paths;
    }

    fn refreshConnectedPaths(self: *Socket) Error!void {
        var new_paths = try self.fetchPaths(self.dst_ia);
        errdefer new_paths.deinit();

        const first = new_paths.first() orelse return error.NoPaths;
        if (first.path_type == .empty) {
            if (self.dst_addr) |dst| {
                if (AddrFamily.of(dst.ip) != self.local_addr_family) return error.AddrFamilyMismatch;
            }
        }

        var new_current: ?*Path = null;
        if (self.paths) |*old| {
            if (new_paths.carryOver(old, self.current_path)) |index| new_current = new_paths.get(index);
            old.deinit();
        }
        self.paths = new_paths;
        self.current_path = new_current;
    }

    /// Binds the socket to an address.
    pub fn bind(self: *Socket, a: SocketAddr) Error!void {
        if (self.is_bound) return error.AlreadyBound;
        if (AddrFamily.of(a.ip) != self.local_addr_family) return error.AddrFamilyMismatch;

        const raw = sockaddr.toRaw(a);
        if (sys.bindFd(self.fd, raw.ptr(), raw.len) != 0) {
            const e = sys.errno();
            if (e == sys.EADDRINUSE) return error.AddrInUse;
            if (e == sys.EADDRNOTAVAIL) return error.AddrNotAvailable;
            sys.eprint("ERROR: encountered an unexpected error when binding (code: {d})\n", .{e});
            return error.Generic;
        }

        var storage = std.mem.zeroes(sys.sockaddr_storage);
        var storage_len: sys.socklen_t = @sizeOf(sys.sockaddr_storage);
        if (sys.getsocknameFd(self.fd, @ptrCast(&storage), &storage_len) != 0) {
            sys.eprint("ERROR: encountered an unexpected error after binding (code: {d})\n", .{sys.errno()});
            return error.Generic;
        }
        const src_addr = sockaddr.fromRaw(@ptrCast(&storage), storage_len) catch return error.Generic;
        self.setSourceAddress(src_addr, true);

        self.is_bound = true;
    }

    /// Fetches the paths to `ia` (`path_fetch.fetch`), applies the policy and connects to `a`.
    pub fn connect(self: *Socket, a: SocketAddr, ia: Ia) Error!void {
        if (self.network == null) return error.NetworkUnknown;
        try self.bindIfUnbound();

        const old_dst_addr = self.dst_addr;
        const old_dst_ia = self.dst_ia;

        self.dst_addr = a;
        self.dst_ia = ia;

        self.refreshConnectedPaths() catch |e| {
            // The paths still belong to the old destination
            self.dst_addr = old_dst_addr;
            self.dst_ia = old_dst_ia;
            return e;
        };

        self.is_connected = true;
    }

    pub fn checkSendFlags(flags: c_int) Error!void {
        if (flags & IMPLEMENTED_SEND_FLAGS != flags) return error.FlagNotImplemented;
    }

    pub fn checkRecvFlags(flags: c_int) Error!void {
        if (flags & IMPLEMENTED_RECV_FLAGS != flags) return error.FlagNotImplemented;
    }

    /// Sends one packet with the payload `data`, see `sendMsgV`.
    pub fn sendMsg(self: *Socket, data: []const u8, dest: Dest, dst_ia: Ia, path: ?*const Path, flags: c_int) Error!usize {
        const iov = [_]sys.iovec_const{.{ .base = data.ptr, .len = data.len }};
        return self.sendMsgV(&iov, dest, dst_ia, path, flags);
    }

    /// Sends one packet with the payload of the buffers, which are sent from where they are (nothing is copied).
    /// `path` null: the selected path of a connected socket (re-fetched when it expired), or the cached paths to a
    /// destination the socket is not connected to (fetched the first time); the supported flags are MSG_DONTWAIT,
    /// MSG_MORE and MSG_CONFIRM. Returns the number of bytes of data sent.
    pub fn sendMsgV(self: *Socket, data: []const sys.iovec_const, dest: Dest, dst_ia: Ia, path: ?*const Path, flags: c_int) Error!usize {
        if (path == null and self.network == null) return error.NetworkUnknown;
        try checkSendFlags(flags);
        try self.bindIfUnbound();

        var ia = dst_ia;
        var dst_addr: ?SocketAddr = null;
        switch (dest) {
            .connected => {
                if (!self.is_connected) return error.NotConnected;
                ia = self.dst_ia;
                dst_addr = self.dst_addr;
            },
            .addr => |a| dst_addr = a,
            .invalid => {},
        }

        if (path) |p| {
            if (p.dst != ia) return error.DstMismatch;
        }

        // Handle path, there are 3 different cases:
        // 1. No path was provided but destination IA matches the connected IA
        //    --> Use connected path
        // 2. No path was provided and destination IA does not match the connected IA
        //    --> Use the cached paths to the destination, which are fetched the first time
        // 3. A path was provided as an argument
        //    --> Use the provided path
        if (path) |p| return self.buildAndSend(p, data, dst_addr, flags);
        if (self.is_connected and self.dst_ia == ia) return self.sendConnectedPath(data, dst_addr, flags);
        return self.sendCachedPath(data, dst_addr, ia, flags);
    }

    // Gets the paths to a destination that the socket is not connected to. They are fetched if they are not in the
    // cache or if they need to be refreshed.
    fn cachedPaths(self: *Socket, dst_ia: Ia, refresh: bool) Error!*PathCollection {
        if (!refresh) {
            if (self.path_cache.get(dst_ia)) |paths| return paths;
        }
        var paths = try self.fetchPaths(dst_ia);
        if (paths.len() == 0) {
            paths.deinit();
            return error.NoPaths;
        }
        return self.path_cache.put(dst_ia, paths);
    }

    fn sendCachedPath(self: *Socket, data: []const sys.iovec_const, dst: ?SocketAddr, dst_ia: Ia, flags: c_int) Error!usize {
        const paths = try self.cachedPaths(dst_ia, false);
        return self.buildAndSend(paths.first().?, data, dst, flags) catch |e| {
            if (e != error.PathExpired) return e;
            const fresh = try self.cachedPaths(dst_ia, true);
            return self.buildAndSend(fresh.first().?, data, dst, flags);
        };
    }

    fn selectPath(self: *Socket) ?*Path {
        const paths = &(self.paths orelse return null);
        // The collection is only changed through the pointer that the selector gets (the selector may sort it)
        self.current_path = self.selector.select(@constCast(paths), self.current_path);
        return self.current_path;
    }

    fn sendConnectedPath(self: *Socket, data: []const sys.iovec_const, dst: ?SocketAddr, flags: c_int) Error!usize {
        const path = self.selectPath() orelse return error.NoPaths;
        return self.buildAndSend(path, data, dst, flags) catch |e| {
            if (e != error.PathExpired) return e;
            try self.refreshConnectedPaths();
            const fresh = self.selectPath() orelse return error.NoPaths;
            return self.buildAndSend(fresh, data, dst, flags);
        };
    }

    /// Builds the headers of the packet and sends them with the path and the data, as the vectors of one message:
    /// nothing is copied or allocated. Returns the number of bytes of data sent.
    fn buildAndSend(self: *Socket, path: *const Path, data: []const sys.iovec_const, dst_opt: ?SocketAddr, flags: c_int) Error!usize {
        if (path.metadata) |meta| {
            if (meta.expiry <= sys.realtime().sec + PATH_EXPIRATION_THRESHOLD_IN_SECONDS) return error.PathExpired;
        }

        // Destination
        const dst = dst_opt orelse return error.AddrFamilyUnknown;
        const raw_dst = rawAddr(dst.ip);

        // Source
        const src = try self.getSourceAddress();
        const raw_src = rawAddr(src.ip);

        var data_len: usize = 0;
        for (data) |v| data_len += v.len;
        if (data_len > std.math.maxInt(u16)) return error.MsgTooLarge;
        if (data.len > IOV_MAX) return error.MsgTooLarge;

        // The header of the packet is followed by the path, the header of the UDP or SCMP message and the data. They
        // are sent together as the vectors of one message, so nothing is copied or allocated.
        var packet: Packet = .{
            .version = 0,
            .traffic_class = 0,
            .flow_id = 1,
            .next_hdr = @backingInt(self.protocol),
            .path_type = @backingInt(path.path_type),
            .dst_addr_type = raw_dst.addr_type,
            .src_addr_type = raw_src.addr_type,
            .dst_ia = path.dst,
            .src_ia = path.src,
            .dst_addr = raw_dst.bytes,
            .src_addr = raw_src.bytes,
            .path_hdr = path.raw[0..path.headerLen()],
        };
        var packet_hdr: [packet_mod.MAX_HDR_LEN]u8 = undefined;
        var udp_hdr: [udp_mod.UDP_HDR_LEN]u8 = undefined;
        var scmp_hdr: [scmp.SCMP_HDR_LEN]u8 = undefined;
        var iov: [IOV_MAX + 3]sys.iovec_const = undefined;
        var iov_len: usize = 1;

        if (packet.path_hdr.len > 0) {
            iov[iov_len] = .{ .base = packet.path_hdr.ptr, .len = packet.path_hdr.len };
            iov_len += 1;
        }

        if (self.protocol == .udp) {
            const udp: udp_mod.Udp = .{ .src_port = src.port, .dst_port = dst.port, .data_length = @intCast(data_len) };
            const n = try udp.serialize(&udp_hdr);
            packet.payload_len = @intCast(udp.len());

            var checksum = Checksum.init(&packet, packet.payload_len, @backingInt(Proto.udp));
            checksum.add(udp_hdr[0..n]);
            checksum.addIov(data, data_len);
            std.mem.writeInt(u16, udp_hdr[6..8], checksum.finish(), .big);

            iov[iov_len] = .{ .base = &udp_hdr, .len = n };
            iov_len += 1;

            for (data) |v| {
                iov[iov_len] = v;
                iov_len += 1;
            }
        } else {
            if (data_len < scmp.SCMP_HDR_LEN) return error.PacketFieldInvalid;
            packet.payload_len = @intCast(data_len);

            // The checksum is in the message of the caller, which is not changed. Its header is sent from a copy that
            // has the checksum, followed by the rest of the message.
            var skip: usize = scmp.SCMP_HDR_LEN;
            const rest = iov[iov_len + 1 ..][0..data.len];
            for (data, rest) |part, *r| {
                const copied = @min(part.len, skip);
                @memcpy(scmp_hdr[scmp.SCMP_HDR_LEN - skip ..][0..copied], part.base[0..copied]);
                skip -= copied;
                r.* = .{ .base = part.base + copied, .len = part.len - copied };
            }

            std.mem.writeInt(u16, scmp_hdr[2..4], 0, .big);
            var checksum = Checksum.init(&packet, packet.payload_len, @backingInt(Proto.scmp));
            checksum.add(&scmp_hdr);
            checksum.addIov(rest, data_len - scmp.SCMP_HDR_LEN);
            std.mem.writeInt(u16, scmp_hdr[2..4], checksum.finish(), .big);

            iov[iov_len] = .{ .base = &scmp_hdr, .len = scmp_hdr.len };
            iov_len += 1 + data.len;
        }

        const hdr_len = try packet.serialize(&packet_hdr);
        iov[0] = .{ .base = &packet_hdr, .len = hdr_len };
        const packet_len = packet.len();

        const next_hop: SocketAddr = switch (path.path_type) {
            .scion => path.underlay_next_hop orelse return error.Generic,
            .empty => dst,
            else => return error.PathTypeInvalid,
        };
        if (AddrFamily.of(next_hop.ip) != self.local_addr_family) return error.AddrFamilyMismatch;

        const transmit_time = sys.realtime();

        const raw = sockaddr.toRaw(next_hop);
        var msg = std.mem.zeroes(sys.msghdr_const);
        msg.name = raw.ptr();
        msg.namelen = raw.len;
        msg.iov = &iov;
        msg.iovlen = @intCast(iov_len);
        var sent: isize = undefined;
        while (true) {
            sent = sys.sendmsgFd(self.fd, &msg, flags);
            if (sent == -1 and sys.errno() == sys.EINTR) continue;
            break;
        }

        if (sent < 0) {
            const e = sys.errno();
            if (e == sys.EAGAIN) return error.WouldBlock;
            if (e == sys.EACCES) return error.AddrInvalid;
            if (e == sys.EOPNOTSUPP) return error.FlagNotSupported;
            if (e == sys.ENOMEM) return error.OutOfMemory;
            if (e == sys.ENOBUFS) return error.OutputQueueFull;
            if (e == sys.EMSGSIZE) return error.MsgTooLarge;
            sys.eprint("ERROR: encountered an unexpected error when sending packets ({s}, code {d})\n", .{ sys.strerrorText(e), e });
            return error.SendFail;
        }

        if (sent > 0) {
            if (self.debug) {
                sys.print("Sending packet over the following path:\n", .{});
                printPath(path);
                sys.print("\n", .{});
            }
            // Packet partially transmitted
            if (@as(usize, @intCast(sent)) != packet_len) return error.SendFail;
            timestamp.recordSent(self, transmit_time);
            return data_len;
        }
        return 0;
    }

    /// Sends `data` in one packet to the destination the socket is connected to (`scion_send`). Returns the number of
    /// bytes sent; `error.NotConnected` if the socket is not connected.
    pub fn send(self: *Socket, data: []const u8) Error!usize {
        if (self.network == null) return error.NetworkUnknown;
        return self.sendMsg(data, .connected, Ia.fromRaw(0), null, 0);
    }

    /// Sends `data` in one packet to `dst` in the AS `dst_ia` (`scion_sendto`), over `path`, or with a null `path`
    /// over a path the socket fetches (it needs a network then). Returns the number of bytes sent.
    pub fn sendTo(self: *Socket, data: []const u8, dst: SocketAddr, dst_ia: Ia, path: ?*const Path) Error!usize {
        return self.sendMsg(data, .{ .addr = dst }, dst_ia, path, 0);
    }

    /// Receives one packet into `buf` (`scion_recv`); returns the number of bytes received. A longer packet is cut to
    /// the length of `buf`.
    pub fn recv(self: *Socket, buf: []u8) Error!usize {
        return (try self.recvFrom(buf, null)).len;
    }

    /// Receives one packet into `buf` (`scion_recvfrom`): the message tells its length and its sender. If `path` is
    /// given, the path the packet took is stored in it (create it with `Path.initReceiving` so that receiving does not
    /// allocate memory); reverse it to answer the sender.
    pub fn recvFrom(self: *Socket, buf: []u8, path: ?*Path) Error!RecvMsg {
        const iov = [_]sys.iovec{.{ .base = buf.ptr, .len = buf.len }};
        return self.recvMsg(&iov, null, 0, path);
    }

    /// Receives a packet into the buffers. The headers are received in a buffer on the stack and the packet continues
    /// in the buffers of the caller, so the data is copied once, within the buffers, and no memory is allocated. Data
    /// that is longer than the buffers is truncated (MSG_TRUNC). If `path` is given, the path the packet took is
    /// stored in it (`Path.setRaw`: its buffer is reused).
    pub fn recvMsg(self: *Socket, bufs: []const sys.iovec, control: ?[]u8, flags: c_int, path: ?*Path) Error!RecvMsg {
        try checkRecvFlags(flags);
        if (flags & sys.MSG_ERRQUEUE != 0) {
            // The error queue holds no SCION packets, use recvErrorQueue
            return error.FlagNotImplemented;
        }
        if (bufs.len > IOV_MAX) return error.MsgTooLarge;

        var buf_len: usize = 0;
        for (bufs) |b| buf_len += b.len;

        while (true) {
            var underlay_addr = std.mem.zeroes(sys.sockaddr_storage);
            var head: [RECV_HEAD_LEN]u8 = undefined;
            var iov: [IOV_MAX + 1]sys.iovec = undefined;
            iov[0] = .{ .base = &head, .len = head.len };
            for (bufs, 1..) |b, i| iov[i] = b;
            var raw_msg = std.mem.zeroes(sys.msghdr);
            raw_msg.name = @ptrCast(&underlay_addr);
            raw_msg.namelen = @sizeOf(sys.sockaddr_storage);
            raw_msg.iov = &iov;
            raw_msg.iovlen = @intCast(bufs.len + 1);
            if (control) |c| {
                raw_msg.control = c.ptr;
                raw_msg.controllen = @intCast(c.len);
            }

            var received: isize = undefined;
            while (true) {
                received = sys.recvmsgFd(self.fd, &raw_msg, flags);
                if (received == -1 and sys.errno() == sys.EINTR) continue;
                break;
            }
            if (received < 0) {
                const e = sys.errno();
                if (e == sys.EAGAIN) return error.WouldBlock;
                sys.eprint("ERROR: encountered an unexpected error when receiving packets ({s}, code {d})\n", .{ sys.strerrorText(e), e });
                return error.RecvFail;
            }

            if (try self.acceptPacket(&head, @intCast(received), &raw_msg, bufs, buf_len, control, path)) |msg| return msg;

            if (flags & sys.MSG_PEEK != 0) {
                // A peek leaves the packet queued, so consume an ignored one to get to the next packet
                var discarded: [1]u8 = undefined;
                var ret: isize = undefined;
                while (true) {
                    ret = sys.recvFd(self.fd, &discarded, 1, sys.MSG_DONTWAIT);
                    if (ret == -1 and sys.errno() == sys.EINTR) continue;
                    break;
                }
                if (ret < 0 and sys.errno() != sys.EAGAIN and sys.errno() != sys.EWOULDBLOCK) return error.RecvFail;
            }
        }
    }

    /// Checks a received packet and returns the message, or null if the packet is ignored.
    fn acceptPacket(
        self: *Socket,
        head: *const [RECV_HEAD_LEN]u8,
        received_len: usize,
        raw_msg: *const sys.msghdr,
        bufs: []const sys.iovec,
        buf_len: usize,
        control: ?[]u8,
        path: ?*Path,
    ) Error!?RecvMsg {
        const head_len = @min(received_len, head.len);

        // Ignore packets that cannot be parsed
        const packet = Packet.deserialize(head[0..head_len]) catch return null;

        // A packet that is shorter than its header announces is malformed, unless it did not fit in the buffers
        const hdr_len = packet.hdrLen();
        const truncated = raw_msg.flags & sys.MSG_TRUNC != 0;
        if (!truncated and received_len < hdr_len + packet.payload_len) return null;

        // Packet is for another AS
        if (self.network) |n| {
            if (packet.dst_ia != n.topology.ia) return null;
        }

        // The part of the payload that was received, and the part of it that is in the head buffer
        const payload_len = @min(received_len - hdr_len, packet.payload_len);
        const head_payload_len = @min(head_len - hdr_len, payload_len);
        const head_payload = packet.payload[0..head_payload_len];

        var src_port: u16 = undefined;
        // Where the data starts in the payload, and its length as the headers announce it
        var data_offset: usize = undefined;
        var data_len: usize = undefined;
        if (packet.next_hdr == @backingInt(Proto.udp)) {
            const udp = udp_mod.Udp.deserialize(head_payload) catch return null;
            if (udp.len() > packet.payload_len) return null;
            src_port = udp.src_port;
            data_offset = udp_mod.UDP_HDR_LEN;
            data_len = udp.data_length;
        } else if (packet.next_hdr == @backingInt(Proto.scmp)) {
            // SCMP message
            src_port = 0; // No port on SCMP
            data_offset = 0;
            data_len = packet.payload_len;
        } else {
            return null;
        }

        // The checksum covers the whole message, so it is only verified if the message fit in the buffers. The message
        // starts in the head buffer and continues at the start of the buffers of the caller.
        if (!truncated) {
            var checksum = Checksum.init(&packet, packet.payload_len, packet.next_hdr);
            checksum.add(head_payload);
            checksum.addIov(@ptrCast(bufs), payload_len - head_payload_len);
            if (checksum.finish() != 0) return null;
        }

        // Determine sender address
        const src_ip: addr.Ip = switch (packet_mod.addrTypeLen(packet.src_addr_type)) {
            4 => .{ .v4 = packet.src_addr[0..4].* },
            16 => .{ .v6 = packet.src_addr },
            else => return null,
        };
        const sender_addr: SocketAddr = .{ .ip = src_ip, .port = src_port };

        // SCMP error received. It is in the head buffer, which is as long as an SCMP error can be.
        if (packet.next_hdr == @backingInt(Proto.scmp) and scmp.isError(head_payload)) {
            // Mark the affected paths as down and trigger the SCMP error handler
            if (self.paths != null or self.scmp_error_handler != null) {
                // The quoted packet stays in the head buffer, the handler only reads it
                if (scmp.ScmpError.deserialize(head_payload)) |scmp_error| {
                    if (self.paths) |*paths| scmp.markDown(paths, &scmp_error);
                    if (self.scmp_error_handler) |h| h.func(h.ctx, &scmp_error);
                } else |e| {
                    if (self.debug) {
                        sys.eprint("Ignoring an SCMP error message that cannot be parsed ({s}, code {d})\n", .{ @import("../error.zig").message(e), @import("../error.zig").code(e) });
                    }
                }
            }
            return null;
        }

        // Packet has unexpected protocol
        if (packet.next_hdr != @backingInt(self.protocol)) return null;

        // Socket is connected, but packet does not come from connected destination
        if (self.is_connected) {
            if (packet.src_ia != self.dst_ia) return null;
            if (self.dst_addr) |dst| {
                if (!sockaddrEq(self.protocol, dst, sender_addr)) return null;
            }
        }

        // All criteria are met, so we can return the packet

        // Set source address of socket to destination address of packet if not known yet
        if (self.src_ip == null) {
            const dst_ip: ?addr.Ip = switch (packet.dst_addr_type) {
                packet_mod.ADDR_TYPE_T4IP => .{ .v4 = packet.dst_addr[0..4].* },
                packet_mod.ADDR_TYPE_T16IP => .{ .v6 = packet.dst_addr },
                else => null,
            };
            if (dst_ip) |ip| self.setSourceAddress(.{ .ip = ip, .port = 0 }, false);
        }

        // The data that was received, and the part of it that is in the head buffer
        const received_data_len = @min(payload_len -| data_offset, data_len);
        const head_data_len = @min(head_payload_len -| data_offset, received_data_len);
        const recv_len = moveDataToIov(bufs, buf_len, head_payload[data_offset..][0..head_data_len], received_data_len - head_data_len);

        var msg_flags: c_int = @intCast(raw_msg.flags);
        msg_flags &= ~@as(c_int, sys.MSG_TRUNC);
        if (recv_len < data_len) msg_flags |= sys.MSG_TRUNC;

        const controllen: usize = if (control) |c| removeUnimplementedControlMessages(c, @intCast(raw_msg.controllen)) else 0;

        if (path) |p| {
            try p.setRaw(packet.src_ia, packet.dst_ia, @enumFromInt(packet.path_type), packet.path_hdr);
            p.underlay_next_hop = sockaddr.fromRaw(@ptrCast(@alignCast(raw_msg.name.?)), raw_msg.namelen) catch null;
        }

        return .{
            .len = recv_len,
            .src = sender_addr,
            .src_ia = packet.src_ia,
            .msg_flags = msg_flags,
            .controllen = controllen,
        };
    }

    /// Receives a message from the error queue of the underlying socket (Linux; where the kernel puts the transmit
    /// timestamps). Returns the number of bytes of data and of control messages.
    pub fn recvErrorQueue(self: *const Socket, control: []u8, flags: c_int) Error!struct { usize, usize } {
        var msg = std.mem.zeroes(sys.msghdr);
        msg.control = control.ptr;
        msg.controllen = @intCast(control.len);
        const n = try self.recvErrorQueueRaw(&msg, flags);
        return .{ n, @intCast(msg.controllen) };
    }

    /// The same into a raw message (`scion_recvmsg` with MSG_ERRQUEUE).
    pub fn recvErrorQueueRaw(self: *const Socket, msg: *sys.msghdr, flags: c_int) Error!usize {
        if (comptime !sys.is_linux) return error.NotSupported;
        var ret: isize = undefined;
        while (true) {
            ret = sys.recvmsgFd(self.fd, msg, flags);
            if (ret == -1 and sys.errno() == sys.EINTR) continue;
            break;
        }
        if (ret < 0) {
            const e = sys.errno();
            if (e == sys.EAGAIN) return error.WouldBlock;
            sys.eprint("ERROR: encountered an unexpected error when receiving packets ({s}, code {d})\n", .{ sys.strerrorText(e), e });
            return error.RecvFail;
        }
        return @intCast(ret);
    }

    /// Gets a socket option of the underlying socket (or of the library: SCION_SO_DEBUG); returns the length.
    pub fn getOpt(self: *const Socket, level: c_int, name: c_int, value: []u8) Error!usize {
        if (level == sys.SOL_SOCKET and name == SCION_SO_DEBUG) {
            if (value.len < @sizeOf(bool)) return error.BufTooSmall;
            value[0] = @intFromBool(self.debug);
            return @sizeOf(bool);
        }

        var len: sys.socklen_t = @intCast(value.len);
        if (sys.getsockoptFd(self.fd, level, name, value.ptr, &len) == -1) {
            const e = sys.errno();
            if (e == sys.EFAULT) return error.BufTooSmall;
            if (e == sys.EINVAL or e == sys.ENOPROTOOPT) return error.SockOptInvalid;
            sys.eprint("ERROR: encountered an unexpected error when getting socket option ({s}, code {d})\n", .{ sys.strerrorText(e), e });
            return error.Generic;
        }
        return len;
    }

    pub fn setOpt(self: *Socket, level: c_int, name: c_int, value: []const u8) Error!void {
        if (level == sys.SOL_SOCKET and name == SCION_SO_DEBUG) {
            self.debug = value.len > 0 and value[0] != 0;
            return;
        }

        if (sys.setsockoptFd(self.fd, level, name, value.ptr, @intCast(value.len)) == -1) {
            const e = sys.errno();
            if (e == sys.EFAULT) return error.BufTooSmall;
            if (e == sys.EINVAL or e == sys.ENOPROTOOPT) return error.SockOptInvalid;
            sys.eprint("ERROR: encountered an unexpected error when setting socket option ({s}, code {d})\n", .{ sys.strerrorText(e), e });
            return error.Generic;
        }
        if (comptime sys.is_linux) {
            if (level == sys.SOL_SOCKET and name == sys.ext.SO_TIMESTAMPING and value.len >= @sizeOf(i32)) {
                timestamp.flagsChanged(self, std.mem.readInt(i32, value[0..4], @import("builtin").cpu.arch.endian()));
            }
        }
    }

    /// Gets a socket option as a value of type `T` (an integer, a struct like `timeval`, ...), see `getOpt`. A value that
    /// the system returns shorter than `T` is padded with zeros.
    pub fn getOption(self: *const Socket, comptime T: type, level: c_int, name: c_int) Error!T {
        var value = std.mem.zeroes(T);
        _ = try self.getOpt(level, name, std.mem.asBytes(&value));
        return value;
    }

    /// Sets a socket option to a value of any type (an integer, a struct like `timeval`, ...), see `setOpt`.
    pub fn setOption(self: *Socket, level: c_int, name: c_int, value: anytype) Error!void {
        return self.setOpt(level, name, std.mem.asBytes(&value));
    }

    /// The debug mode of the library (`SCION_SO_DEBUG`): the socket prints the paths it fetches and the path of every
    /// packet it sends.
    pub fn setDebug(self: *Socket, debug: bool) void {
        self.debug = debug;
    }

    /// The address of the socket. `error.NotBound` if the socket is not bound and `error.SrcAddrUnknown` if the source
    /// address could not be determined yet.
    pub fn localAddr(self: *const Socket) Error!SocketAddr {
        if (!self.is_bound) return error.NotBound;
        return self.getSourceAddress();
    }

    /// The IA of the socket. `error.NetworkUnknown` for a networkless socket.
    pub fn localIa(self: *const Socket) Error!Ia {
        const net = self.network orelse return error.NetworkUnknown;
        return net.topology.ia;
    }

    /// Sets the policy and applies it to the paths of a connected socket (they are fetched again).
    pub fn setPolicy(self: *Socket, policy: PathPolicy) Error!void {
        self.policy = policy;
        // The cached paths were chosen by the old policy
        self.path_cache.clear();
        if (self.is_connected) try self.refreshConnectedPaths();
    }

    pub fn setSelector(self: *Socket, selector: PathSelector) void {
        self.selector = selector;
    }

    pub fn setScmpErrorHandler(self: *Socket, handler: ?ScmpErrorHandler) void {
        self.scmp_error_handler = handler;
    }
};

fn isUnspecified(ip: addr.Ip) bool {
    return switch (ip) {
        .v4 => |b| std.mem.allEqual(u8, &b, 0),
        .v6 => |b| std.mem.allEqual(u8, &b, 0),
    };
}

fn sockaddrEq(protocol: Proto, a: SocketAddr, b: SocketAddr) bool {
    const ignore_port = protocol == .scmp;
    return a.ip.eql(b.ip) and (ignore_port or a.port == b.port);
}

const RawAddr = struct { addr_type: u8, bytes: [16]u8 };

fn rawAddr(ip: addr.Ip) RawAddr {
    var out: RawAddr = .{ .addr_type = packet_mod.ADDR_TYPE_T4IP, .bytes = @splat(0) };
    switch (ip) {
        .v4 => |b| @memcpy(out.bytes[0..4], &b),
        .v6 => |b| {
            out.addr_type = packet_mod.ADDR_TYPE_T16IP;
            out.bytes = b;
        },
    }
    return out;
}

// Finds the buffer of a message that contains the byte at the offset, and makes the offset relative to that buffer.
fn findIov(iov: []const sys.iovec, offset: *usize) usize {
    var i: usize = 0;
    while (offset.* >= iov[i].len) {
        offset.* -= iov[i].len;
        i += 1;
    }
    return i;
}

// Moves bytes in the buffers of a message to a later offset. They are moved from the end, so they are not overwritten
// before they are moved.
fn iovMoveForward(iov: []const sys.iovec, dst: usize, src: usize, len_in: usize) void {
    var len = len_in;
    while (len > 0) {
        var src_offset = src + len - 1;
        const src_i = findIov(iov, &src_offset);
        var dst_offset = dst + len - 1;
        const dst_i = findIov(iov, &dst_offset);

        // The last bytes that are in one buffer both where they are and where they go
        const chunk = @min(@min(src_offset, dst_offset) + 1, len);
        const from = iov[src_i].base[src_offset + 1 - chunk ..][0..chunk];
        const to = iov[dst_i].base[dst_offset + 1 - chunk ..][0..chunk];
        // @memmove allows the overlap and is vectorized (std.mem.copyBackwards copies byte by byte)
        @memmove(to, from);
        len -= chunk;
    }
}

// Copies bytes to the start of the buffers of a message.
fn copyToIov(iov: []const sys.iovec, src_in: []const u8) void {
    var src = src_in;
    var i: usize = 0;
    while (src.len > 0) : (i += 1) {
        const chunk = @min(iov[i].len, src.len);
        @memcpy(iov[i].base[0..chunk], src[0..chunk]);
        src = src[chunk..];
    }
}

// Puts the data of a received packet at the start of the buffers of a message, as much as fits. The kernel received
// the first part of the data in the head buffer and the rest at the start of the buffers. Returns the length that fits.
fn moveDataToIov(iov: []const sys.iovec, buf_len: usize, head_data: []const u8, rest_len: usize) usize {
    const first_len = @min(head_data.len, buf_len);
    const moved_len = @min(rest_len, buf_len - first_len);

    if (first_len > 0) {
        iovMoveForward(iov, first_len, 0, moved_len);
        copyToIov(iov, head_data[0..first_len]);
    }
    return first_len + moved_len;
}

/// Removes the control messages that the library does not implement, and moves the others to the start of the
/// buffer. Returns the new length of the control messages.
fn removeUnimplementedControlMessages(control: []u8, controllen_in: usize) usize {
    if (comptime !sys.is_linux) return 0;
    const controllen = @min(controllen_in, control.len);
    var kept: usize = 0;
    var it = timestamp.cmsgs(control[0..controllen]);
    while (it.next()) |item| {
        const c = item.msg;
        if (c.level != sys.SOL_SOCKET or c.ty != sys.ext.SCM_TIMESTAMPING) continue;
        const space = @min(timestamp.cmsgSpace(c.data.len), controllen - item.offset);
        @memmove(control[kept .. kept + space], control[item.offset .. item.offset + space]);
        kept += space;
    }
    return kept;
}

/// Prints a path like `scion_path_print`.
fn printPath(path: *const Path) void {
    switch (path.path_type) {
        .empty => sys.print("Hops: Empty Path\n", .{}),
        else => {
            const meta = path.metadata orelse {
                sys.print("Hops: unknown (no metadata)\n", .{});
                return;
            };
            var buf: [768]u8 = undefined;
            var w: std.Io.Writer = .fixed(&buf);
            const ifs = meta.interfaces;
            if (ifs.len > 0) {
                w.print("{f} {d}>", .{ ifs[0].ia, ifs[0].id }) catch {};
                var i: usize = 0;
                while (i < (ifs.len -| 2) / 2) : (i += 1) {
                    const a = ifs[i * 2 + 1];
                    const b = ifs[i * 2 + 2];
                    w.print("{d} {f} {d}>", .{ a.id, a.ia, b.id }) catch {};
                }
                w.print("{d} {f}", .{ ifs[ifs.len - 1].id, ifs[ifs.len - 1].ia }) catch {};
            }
            sys.print("Hops: [{s}] MTU: {d}\n", .{ w.buffered(), meta.mtu });
        },
    }
}

test {
    _ = @import("socket_tests.zig");
}
