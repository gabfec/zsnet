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

//! The tests of `socket.zig` (csnet: tests/unit/data_plane/test_socket.c). The tests of the C functions of the socket
//! API (sendmsg with control messages, ...) are in `capi/socket.zig`.

const std = @import("std");
const testing = std.testing;
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const Ia = @import("../ia.zig").Ia;
const addr = @import("../addr.zig");
const SocketAddr = addr.SocketAddr;
const HopField = @import("../common/hop_field.zig").HopField;
const InfoField = @import("../common/info_field.zig").InfoField;
const PathCollection = @import("../common/path_collection.zig").PathCollection;
const PathMetadata = @import("../control_plane/path_metadata.zig").PathMetadata;
const PathInterface = @import("../control_plane/path_metadata.zig").PathInterface;
const policy = @import("../control_plane/policy.zig");
const path_mod = @import("path.zig");
const Path = path_mod.Path;
const scmp = @import("scmp.zig");
const socket = @import("socket.zig");
const Socket = socket.Socket;
const Dest = socket.Dest;
const timestamp = @import("timestamp.zig");
const fx = @import("socket_fixture.zig");
const ts = @import("test_support.zig");
const packet_mod = @import("packet.zig");
const Packet = packet_mod.Packet;
const Checksum = @import("checksum.zig").Checksum;
const UDP_HDR_LEN = @import("udp.zig").UDP_HDR_LEN;

const gpa = sys.allocator;
const Fixture = fx.Fixture;
const loopbackAddr = fx.loopbackAddr;
const boundAddress = fx.boundAddress;
const bindLoopback = fx.bindLoopback;
const setReceiveTimeout = fx.setReceiveTimeout;
const sendTo = fx.sendTo;
const recv = fx.recv;
const recvOk = fx.recvOk;

fn skipUnlessLinux() !void {
    if (!sys.is_linux) return error.SkipZigTest;
}

const ip6_loopback: addr.Ip = .{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } };

test "socket_creation_errors" {
    var f = Fixture.init();
    defer f.deinit();
    const net = &f.network;
    try testing.expectError(error.NetworkAddrFamilyMismatch, Socket.create(sys.AF_INET6, socket.SOCK_DGRAM, 17, net));
    try testing.expectError(error.AddrFamilyUnknown, Socket.create(12345, socket.SOCK_DGRAM, 17, null));
    try testing.expectError(error.ProtoIncompatible, Socket.create(sys.AF_INET, socket.SOCK_DGRAM, 202, net));
    try testing.expectError(error.SockTypeUnknown, Socket.create(sys.AF_INET, 1, 17, net));
    try testing.expectError(error.ProtoUnknown, Socket.create(sys.AF_INET, socket.SOCK_RAW, 99, net));
}

test "socket_without_network" {
    const sock = try Socket.create(sys.AF_INET, socket.SOCK_DGRAM, 17, null);
    defer sock.destroy();

    const dst = loopbackAddr(30000);
    try testing.expectError(error.NetworkUnknown, sock.sendMsg("x", .connected, Ia.fromRaw(0), null, 0));
    try testing.expectError(error.NetworkUnknown, sock.connect(dst, Ia.fromRaw(0)));

    // Binding works, but without a network the socket has no ISD-AS.
    try sock.bind(loopbackAddr(0));
    try testing.expectError(error.NetworkUnknown, sock.localIa());
}

test "socket_bind_and_getsockname" {
    var f = Fixture.init();
    defer f.deinit();
    const sock = f.udp();
    defer sock.destroy();

    try testing.expectError(error.NotBound, sock.localAddr());

    bindLoopback(sock);
    const bound = boundAddress(sock);
    try testing.expect(bound.ip == .v4);
    try testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, &bound.ip.v4);
    try testing.expect(bound.port != 0);

    try testing.expectEqual(f.ia(), try sock.localIa());

    try testing.expectError(error.AlreadyBound, sock.bind(bound));
}

test "socket_bind_errors" {
    var f = Fixture.init();
    defer f.deinit();
    const first = f.udp();
    defer first.destroy();
    const second = f.udp();
    defer second.destroy();
    bindLoopback(first);
    const bound = boundAddress(first);

    try testing.expectError(error.AddrInUse, second.bind(bound));

    const addr6: SocketAddr = .{ .ip = ip6_loopback, .port = 0 };
    try testing.expectError(error.AddrFamilyMismatch, second.bind(addr6));
}

test "socket_options" {
    var f = Fixture.init();
    defer f.deinit();
    const sock = f.udp();
    defer sock.destroy();

    // The debug option is handled by the library itself.
    try testing.expect(!sock.debug);
    try sock.setOpt(sys.SOL_SOCKET, socket.SCION_SO_DEBUG, &.{1});
    try testing.expect(sock.debug);
    var flag: [1]u8 = undefined;
    try testing.expectEqual(1, try sock.getOpt(sys.SOL_SOCKET, socket.SCION_SO_DEBUG, &flag));
    try testing.expectEqual(1, flag[0]);
    try sock.setOpt(sys.SOL_SOCKET, socket.SCION_SO_DEBUG, &.{0});
    try testing.expect(!sock.debug);

    // Everything else is passed to the underlying socket.
    setReceiveTimeout(sock, 1500);
    var actual: [@sizeOf(sys.timeval)]u8 = undefined;
    const len = try sock.getOpt(sys.SOL_SOCKET, std.c.SO.RCVTIMEO, &actual);
    try testing.expectEqual(actual.len, len);
    var tv: sys.timeval = undefined;
    @memcpy(std.mem.asBytes(&tv), &actual);
    try testing.expectEqual(1, tv.sec);
    try testing.expectEqual(500000, tv.usec);

    var unknown_option: [4]u8 = undefined;
    try testing.expectError(error.SockOptInvalid, sock.getOpt(sys.SOL_SOCKET, 9999, &unknown_option));
}

test "socket_unsupported_flags" {
    var f = Fixture.init();
    defer f.deinit();
    const sock = f.boundUdp();
    defer sock.destroy();

    const dst = loopbackAddr(30000);
    // MSG_OOB
    try testing.expectError(error.FlagNotImplemented, sock.sendMsg("x", .{ .addr = dst }, f.ia(), null, 1));

    var buf: [8]u8 = undefined;
    // MSG_WAITALL
    try testing.expectError(error.FlagNotImplemented, recv(sock, &buf, std.c.MSG.WAITALL));
}

test "socket_send_without_destination" {
    var f = Fixture.init();
    defer f.deinit();
    const sock = f.udp();
    defer sock.destroy();

    // Neither a destination address nor a connected socket.
    try testing.expectError(error.NotConnected, sock.sendMsg("x", .connected, Ia.fromRaw(0), null, 0));
}

test "socket_send_path_for_other_destination" {
    var f = Fixture.init();
    defer f.deinit();
    const sock = f.boundUdp();
    defer sock.destroy();

    const local_ia = f.ia();
    var path = Path.init(local_ia, Ia.fromRaw(local_ia.raw() + 1), .empty, &.{});
    defer path.deinit();

    const dst = loopbackAddr(30000);
    try testing.expectError(error.DstMismatch, sock.sendMsg("x", .{ .addr = dst }, local_ia, &path, 0));
}

test "socket_connect_address_family_mismatch" {
    var f = Fixture.init();
    defer f.deinit();
    const sock = f.udp();
    defer sock.destroy();

    // An IPv6 destination in an IPv4 network.
    const dst: SocketAddr = .{ .ip = ip6_loopback, .port = 30000 };
    try testing.expectError(error.AddrFamilyMismatch, sock.connect(dst, f.ia()));
}

fn countingPolicy(ctx: ?*anyopaque, _: *PathCollection) void {
    const calls: *usize = @ptrCast(@alignCast(ctx.?));
    calls.* += 1;
}

test "socket_sendto_applies_the_policy" {
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.udp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    const receiver_addr = boundAddress(receiver);

    var calls: usize = 0;
    try sender.setPolicy(.{ .ctx = &calls, .func = countingPolicy });

    try testing.expectEqual(5, try sendTo(sender, "hello", receiver_addr, f.ia()));
    try testing.expectEqual(1, calls);
}

fn rejectAll(_: ?*anyopaque, _: *Path) bool {
    return false;
}

fn removeAllPaths(_: ?*anyopaque, paths: *PathCollection) void {
    paths.retain(.{ .func = rejectAll });
}

test "socket_sendto_policy_removes_all_paths" {
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.udp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    const receiver_addr = boundAddress(receiver);

    try sender.setPolicy(.{ .func = removeAllPaths });

    try testing.expectError(error.NoPaths, sendTo(sender, "hello", receiver_addr, f.ia()));
}

test "socket_udp_round_trip" {
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.boundUdp();
    defer sender.destroy();
    const sender_addr = boundAddress(sender);
    const receiver = f.boundUdp();
    defer receiver.destroy();
    const receiver_addr = boundAddress(receiver);
    setReceiveTimeout(receiver, 1000);

    try testing.expectEqual(5, try sendTo(sender, "hello", receiver_addr, f.ia()));

    var buf: [16]u8 = undefined;
    var path = try Path.initReceiving(Ia.fromRaw(0));
    defer path.deinit();
    const msg = try fx.recvPath(receiver, &buf, 0, &path);
    try testing.expectEqual(5, msg.len);
    try testing.expectEqualStrings("hello", buf[0..5]);
    try testing.expect(msg.src.ip == .v4);
    try testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, &msg.src.ip.v4);
    try testing.expectEqual(sender_addr.port, msg.src.port);
    try testing.expectEqual(f.ia(), msg.src_ia);
    try testing.expectEqual(path_mod.PathType.empty, path.path_type);
}

test "socket_empty_payload" {
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.boundUdp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    const receiver_addr = boundAddress(receiver);
    setReceiveTimeout(receiver, 1000);

    try testing.expectEqual(0, try sendTo(sender, "", receiver_addr, f.ia()));

    var buf: [16]u8 = undefined;
    try testing.expectEqual(0, recvOk(receiver, &buf).len);
}

test "socket_receive_is_truncated_to_the_buffer" {
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.boundUdp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    const receiver_addr = boundAddress(receiver);
    setReceiveTimeout(receiver, 1000);

    try testing.expectEqual(10, try sendTo(sender, "0123456789", receiver_addr, f.ia()));

    var buf: [4]u8 = undefined;
    try testing.expectEqual(4, recvOk(receiver, &buf).len);
    try testing.expectEqualStrings("0123", &buf);
}

test "socket_receive_into_several_buffers" {
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.boundUdp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    const receiver_addr = boundAddress(receiver);
    setReceiveTimeout(receiver, 1000);

    try testing.expectEqual(10, try sendTo(sender, "0123456789", receiver_addr, f.ia()));

    var a: [3]u8 = undefined;
    var b: [4]u8 = undefined;
    var c: [8]u8 = undefined;
    var bufs = [_]sys.iovec{
        .{ .base = &a, .len = a.len },
        .{ .base = &b, .len = b.len },
        .{ .base = &c, .len = c.len },
    };
    const msg = try receiver.recvMsg(&bufs, null, 0, null);
    try testing.expectEqual(10, msg.len);
    try testing.expectEqualStrings("012", &a);
    try testing.expectEqualStrings("3456", &b);
    try testing.expectEqualStrings("789", c[0..3]);
}

test "socket_receive_without_data_would_block" {
    var f = Fixture.init();
    defer f.deinit();
    const sock = f.boundUdp();
    defer sock.destroy();

    var buf: [4]u8 = undefined;
    try testing.expectError(error.WouldBlock, recv(sock, &buf, sys.MSG_DONTWAIT));

    setReceiveTimeout(sock, 50);
    try testing.expectError(error.WouldBlock, recv(sock, &buf, 0));
}

test "socket_connected_round_trip" {
    var f = Fixture.init();
    defer f.deinit();
    const client = f.boundUdp();
    defer client.destroy();
    const client_addr = boundAddress(client);
    const server = f.boundUdp();
    defer server.destroy();
    const server_addr = boundAddress(server);
    setReceiveTimeout(client, 1000);
    setReceiveTimeout(server, 1000);

    try client.connect(server_addr, f.ia());
    try server.connect(client_addr, f.ia());

    var buf: [16]u8 = undefined;
    try testing.expectEqual(4, try client.sendMsg("ping", .connected, Ia.fromRaw(0), null, 0));
    try testing.expectEqual(4, recvOk(server, &buf).len);
    try testing.expectEqualStrings("ping", buf[0..4]);

    try testing.expectEqual(4, try server.sendMsg("pong", .connected, Ia.fromRaw(0), null, 0));
    try testing.expectEqual(4, recvOk(client, &buf).len);
    try testing.expectEqualStrings("pong", buf[0..4]);
}

test "socket_connected_ignores_other_senders" {
    var f = Fixture.init();
    defer f.deinit();
    const peer = f.boundUdp();
    defer peer.destroy();
    const peer_addr = boundAddress(peer);
    const stranger = f.boundUdp();
    defer stranger.destroy();
    const server = f.boundUdp();
    defer server.destroy();
    const server_addr = boundAddress(server);
    setReceiveTimeout(server, 1000);

    try server.connect(peer_addr, f.ia());

    // The stranger's packet arrives first but must be skipped.
    try testing.expectEqual(8, try sendTo(stranger, "stranger", server_addr, f.ia()));
    try testing.expectEqual(4, try sendTo(peer, "peer", server_addr, f.ia()));

    var buf: [16]u8 = undefined;
    try testing.expectEqual(4, recvOk(server, &buf).len);
    try testing.expectEqualStrings("peer", buf[0..4]);
}

test "socket_scmp_echo_round_trip" {
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.scmp();
    defer sender.destroy();
    const receiver = f.scmp();
    defer receiver.destroy();
    bindLoopback(sender);
    bindLoopback(receiver);
    const receiver_addr = boundAddress(receiver);
    setReceiveTimeout(receiver, 1000);

    const data = [_]u8{ 1, 2, 3 };
    const echo: scmp.ScmpEcho = .{ .kind = .echo_request, .id = 7, .seqno = 3, .data = &data };
    var request: [scmp.SCMP_ECHO_HDR_LEN + 3]u8 = undefined;
    try echo.serialize(&request);

    try testing.expectEqual(request.len, try sendTo(sender, &request, receiver_addr, f.ia()));

    var buf: [32]u8 = undefined;
    const msg = recvOk(receiver, &buf);
    try testing.expectEqual(request.len, msg.len);

    const received = try scmp.ScmpEcho.deserialize(buf[0..request.len]);
    try testing.expectEqual(scmp.ScmpType.echo_request, received.kind);
    try testing.expectEqual(7, received.id);
    try testing.expectEqual(3, received.seqno);
    try testing.expectEqualSlices(u8, &data, received.data);

    // SCMP has no ports.
    try testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, &msg.src.ip.v4);
    try testing.expectEqual(0, msg.src.port);
}

/// What an SCMP error handler saw.
const ErrorRecord = struct {
    count: usize = 0,
    kind: scmp.ScmpType = @fromBackingInt(@intCast(0)),
    code: u8 = 0,
    packet_len: usize = 0,
};

fn recordError(ctx: ?*anyopaque, err: *const scmp.ScmpError) void {
    const r: *ErrorRecord = @ptrCast(@alignCast(ctx.?));
    r.count += 1;
    r.kind = err.kind;
    r.code = err.code;
    r.packet_len = err.packet.len;
}

// The automated version of the scmp_error and scmp_error_generator examples.
test "socket_scmp_error_calls_the_callback" {
    var f = Fixture.init();
    defer f.deinit();
    const generator = f.scmp();
    defer generator.destroy();
    const sock = f.udp();
    defer sock.destroy();
    bindLoopback(generator);
    bindLoopback(sock);
    const sock_addr = boundAddress(sock);
    setReceiveTimeout(sock, 100);

    var record: ErrorRecord = .{};
    sock.setScmpErrorHandler(.{ .ctx = &record, .func = recordError });

    // Destination unreachable, code 4 (port unreachable), with two bytes of the offending packet.
    const err = [_]u8{ 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xaa, 0xbb };
    try testing.expectEqual(err.len, try sendTo(generator, &err, sock_addr, f.ia()));

    // The error is not returned as data.
    var buf: [16]u8 = undefined;
    try testing.expectError(error.WouldBlock, recv(sock, &buf, 0));

    try testing.expectEqual(1, record.count);
    try testing.expectEqual(scmp.ScmpType.destination_unreachable, record.kind);
    try testing.expectEqual(4, record.code);
    try testing.expectEqual(2, record.packet_len);
}

fn externalInterfaceDownMessage(ia: Ia, interface: u64, out: *[20]u8) []u8 {
    const err: scmp.ScmpError = .{
        .kind = .external_interface_down,
        .info = .{ .external_interface_down = .{ .ia = ia, .interface = interface } },
    };
    std.debug.assert(err.len() == out.len);
    err.serialize(out) catch unreachable;
    return out;
}

test "socket_scmp_error_with_small_buffer" {
    var f = Fixture.init();
    defer f.deinit();
    const generator = f.scmp();
    defer generator.destroy();
    const sock = f.udp();
    defer sock.destroy();
    bindLoopback(generator);
    bindLoopback(sock);
    const sock_addr = boundAddress(sock);
    setReceiveTimeout(sock, 100);

    var record: ErrorRecord = .{};
    sock.setScmpErrorHandler(.{ .ctx = &record, .func = recordError });

    var message_buf: [20]u8 = undefined;
    const message = externalInterfaceDownMessage(f.ia(), 5, &message_buf);
    try testing.expectEqual(message.len, try sendTo(generator, message, sock_addr, f.ia()));

    // The buffer is smaller than the error message
    var buf: [4]u8 = undefined;
    try testing.expectError(error.WouldBlock, recv(sock, &buf, 0));

    try testing.expectEqual(1, record.count);
    try testing.expectEqual(scmp.ScmpType.external_interface_down, record.kind);
}

test "socket_invalid_scmp_error_is_ignored" {
    var f = Fixture.init();
    defer f.deinit();
    const generator = f.scmp();
    defer generator.destroy();
    const sock = f.udp();
    defer sock.destroy();
    bindLoopback(generator);
    bindLoopback(sock);
    const sock_addr = boundAddress(sock);
    setReceiveTimeout(sock, 100);

    var record: ErrorRecord = .{};
    sock.setScmpErrorHandler(.{ .ctx = &record, .func = recordError });

    // Type 3 is not defined, and the second message is too short for its type.
    const unknown_type = [_]u8{ 0x03, 0, 0, 0, 0, 0, 0, 0 };
    const too_short = [_]u8{ 0x01, 0x04, 0x00, 0x00 };
    for ([_][]const u8{ &unknown_type, &too_short }) |err| {
        try testing.expectEqual(err.len, try sendTo(generator, err, sock_addr, f.ia()));
        var buf: [16]u8 = undefined;
        try testing.expectError(error.WouldBlock, recv(sock, &buf, 0));
    }

    try testing.expectEqual(0, record.count);
}

test "socket_scmp_informational_message_is_not_an_error" {
    var f = Fixture.init();
    defer f.deinit();
    const generator = f.scmp();
    defer generator.destroy();
    const sock = f.udp();
    defer sock.destroy();
    bindLoopback(generator);
    bindLoopback(sock);
    const sock_addr = boundAddress(sock);
    setReceiveTimeout(sock, 100);

    var record: ErrorRecord = .{};
    sock.setScmpErrorHandler(.{ .ctx = &record, .func = recordError });

    // An echo request is neither an error nor UDP, so a UDP socket skips it.
    const echo = [_]u8{ 0x80, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01 };
    try testing.expectEqual(echo.len, try sendTo(generator, &echo, sock_addr, f.ia()));

    var buf: [16]u8 = undefined;
    try testing.expectError(error.WouldBlock, recv(sock, &buf, 0));
    try testing.expectEqual(0, record.count);
}

/// A path of two hop fields, from this AS through interface 11 to a neighbor entered through interface 12.
fn twoHopPath(next_hop: SocketAddr, ia: Ia) Path {
    var header: path_mod.PathHeader = .{};
    header.meta = .{ .curr_inf = 0, .curr_hf = 0, .seg_len = .{ 2, 0, 0 } };
    header.info_buf[0] = .{ .cons_dir = true };
    header.num_infos = 1;
    header.hop_buf[0] = .{ .exp_time = 63, .cons_egress = 11 };
    header.hop_buf[1] = .{ .exp_time = 63, .cons_ingress = 12 };
    header.num_hops = 2;
    const raw = gpa.alloc(u8, header.serializedLen()) catch @panic("out of memory");
    header.serializeInto(raw);
    var path = Path.init(ia, ia, .scion, raw);
    path.underlay_next_hop = next_hop;
    return path;
}

// A traceroute as the command does it, with a socket that plays the border router.
test "socket_traceroute_with_router_alert" {
    var f = Fixture.init();
    defer f.deinit();
    const tracer = f.scmp();
    defer tracer.destroy();
    const router = f.scmp();
    defer router.destroy();
    bindLoopback(tracer);
    bindLoopback(router);
    const tracer_addr = boundAddress(tracer);
    const router_addr = boundAddress(router);
    setReceiveTimeout(tracer, 1000);
    setReceiveTimeout(router, 1000);

    const ia = f.ia();
    var path = twoHopPath(router_addr, ia);
    defer path.deinit();

    var received_path = try Path.initReceiving(Ia.fromRaw(0));
    defer received_path.deinit();
    for (0..2) |interface_index| {
        // Request, the router alert is set for one interface
        try path.setRouterAlert(interface_index);
        const request: scmp.ScmpTraceroute = .{
            .kind = .traceroute_request,
            .id = tracer_addr.port,
            .seqno = @intCast(interface_index),
            .ia = Ia.fromRaw(0),
            .interface = 0,
        };
        var buf: [24]u8 = undefined;
        try request.serialize(&buf);
        try testing.expectEqual(buf.len, try tracer.sendMsg(&buf, .{ .addr = router_addr }, ia, &path, 0));

        // The router sees the request and the path with the flag
        const msg = try fx.recvPath(router, &buf, 0, &received_path);
        try testing.expectEqual(buf.len, msg.len);
        var received = try scmp.ScmpTraceroute.deserialize(&buf);
        try testing.expectEqual(scmp.ScmpType.traceroute_request, received.kind);
        try testing.expectEqual(tracer_addr.port, received.id);
        try testing.expectEqual(interface_index, received.seqno);

        const header = try path_mod.PathHeader.deserialize(received_path.raw);
        const first = header.hop_buf[0];
        const second = header.hop_buf[1];
        // Interface 11 is left through the egress interface of the first hop field, 12 is entered through the
        // ingress interface of the second one.
        try testing.expectEqual(interface_index == 0, first.egress_router_alert);
        try testing.expect(!first.ingress_router_alert);
        try testing.expectEqual(interface_index == 1, second.ingress_router_alert);
        try testing.expect(!second.egress_router_alert);

        // The router answers, the socket accepts the reply although it does not come from the destination
        const reply: scmp.ScmpTraceroute = .{
            .kind = .traceroute_reply,
            .id = received.id,
            .seqno = received.seqno,
            .ia = ia,
            .interface = if (interface_index == 0) 11 else 12,
        };
        try reply.serialize(&buf);
        try testing.expectEqual(buf.len, try sendTo(router, &buf, tracer_addr, ia));

        const msg2 = try recv(tracer, &buf, 0);
        try testing.expectEqual(buf.len, msg2.len);
        received = try scmp.ScmpTraceroute.deserialize(&buf);
        try testing.expectEqual(scmp.ScmpType.traceroute_reply, received.kind);
        try testing.expectEqual(interface_index, received.seqno);
        try testing.expectEqual(ia, received.ia);
        try testing.expectEqual(@as(u64, if (interface_index == 0) 11 else 12), received.interface);
        try testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, &msg2.src.ip.v4);
    }
}

fn recvWithControl(sock: *Socket, buf: []u8, control: []u8) !socket.RecvMsg {
    var iov = [_]sys.iovec{.{ .base = buf.ptr, .len = buf.len }};
    return sock.recvMsg(&iov, control, 0, null);
}

test "socket_receive_no_control_messages" {
    try skipUnlessLinux();
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.boundUdp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    const receiver_addr = boundAddress(receiver);
    setReceiveTimeout(receiver, 1000);

    try testing.expectEqual(1, try sendTo(sender, "x", receiver_addr, f.ia()));

    var buf: [16]u8 = undefined;
    var control: fx.ControlBuffer = .{};
    const msg = try recvWithControl(receiver, &buf, control.bytes[0..timestamp.cmsgSpace(timestamp.SCM_TIMESTAMPING_LEN)]);
    try testing.expectEqual(1, msg.len);
    try testing.expectEqual(0, msg.controllen);
}

test "socket_receive_error_queue" {
    try skipUnlessLinux();
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.boundUdp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    const receiver_addr = boundAddress(receiver);
    setReceiveTimeout(sender, 1000);

    const x = sys.ext;
    const timestamping: i32 = @bitCast(x.SOF_TIMESTAMPING_TX_SOFTWARE | x.SOF_TIMESTAMPING_SOFTWARE);
    try sender.setOpt(sys.SOL_SOCKET, x.SO_TIMESTAMPING, std.mem.asBytes(&timestamping));

    try testing.expectEqual(1, try sendTo(sender, "x", receiver_addr, f.ia()));

    // The buffer has room for the timestamp only, the error message that comes with it is cut off.
    var control: fx.ControlBuffer = .{};
    const got = try sender.recvErrorQueue(control.bytes[0..timestamp.cmsgSpace(timestamp.SCM_TIMESTAMPING_LEN)], sys.MSG_ERRQUEUE);
    try testing.expectEqual(0, got[0]);

    var it = timestamp.cmsgs(control.bytes[0..got[1]]);
    var found: ?timestamp.Cmsg = null;
    while (it.next()) |item| {
        if (item.msg.level == sys.SOL_SOCKET and item.msg.ty == x.SCM_TIMESTAMPING) {
            found = item.msg;
            break;
        }
    }
    const data = (found orelse return error.NoScmTimestampingMessage).data;
    try testing.expect(data.len >= timestamp.SCM_TIMESTAMPING_LEN);
    var first: sys.timespec = undefined;
    @memcpy(std.mem.asBytes(&first), data[0..@sizeOf(sys.timespec)]);
    try testing.expect(first.sec > 0);
}

const IP_PKTINFO = 8;

/// Receives a packet with the control messages the underlying socket is asked for; returns the length of the
/// control messages that remain.
fn receiveWithControlMessages(f: *const Fixture, timestamping: u32, control: []u8) !usize {
    const sender = f.boundUdp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    setReceiveTimeout(receiver, 1000);
    const receiver_addr = boundAddress(receiver);

    // The underlying socket returns the destination address of the packet in a control message.
    const one: i32 = 1;
    try receiver.setOpt(sys.IPPROTO_IP, IP_PKTINFO, std.mem.asBytes(&one));
    if (timestamping != 0) {
        const t: i32 = @bitCast(timestamping);
        try receiver.setOpt(sys.SOL_SOCKET, sys.ext.SO_TIMESTAMPING, std.mem.asBytes(&t));
        fx.waitForKernelTimestamping();
    }

    try testing.expectEqual(1, try sendTo(sender, "x", receiver_addr, f.ia()));

    var buf: [16]u8 = undefined;
    const msg = try recvWithControl(receiver, &buf, control);
    try testing.expectEqual(1, msg.len);
    return msg.controllen;
}

test "socket_receive_drops_control_messages" {
    try skipUnlessLinux();
    var f = Fixture.init();
    defer f.deinit();
    var control: fx.ControlBuffer = .{};
    const controllen = try receiveWithControlMessages(&f, 0, &control.bytes);
    try testing.expectEqual(0, controllen);
}

test "socket_receive_keeps_the_timestamps" {
    try skipUnlessLinux();
    var f = Fixture.init();
    defer f.deinit();
    var control: fx.ControlBuffer = .{};
    const x = sys.ext;
    const controllen = try receiveWithControlMessages(&f, x.SOF_TIMESTAMPING_SOFTWARE | x.SOF_TIMESTAMPING_RX_SOFTWARE, &control.bytes);

    // The timestamps are the only control message that remains.
    try testing.expectEqual(timestamp.cmsgSpace(timestamp.SCM_TIMESTAMPING_LEN), controllen);
    var it = timestamp.cmsgs(control.bytes[0..controllen]);
    var count: usize = 0;
    while (it.next()) |item| {
        count += 1;
        try testing.expectEqual(sys.SOL_SOCKET, item.msg.level);
        try testing.expectEqual(x.SCM_TIMESTAMPING, item.msg.ty);
    }
    try testing.expectEqual(1, count);
}

test "socket_receive_empty_error_queue" {
    try skipUnlessLinux();
    var f = Fixture.init();
    defer f.deinit();
    const sock = f.boundUdp();
    defer sock.destroy();

    var control: fx.ControlBuffer = .{};
    try testing.expectError(
        error.WouldBlock,
        sock.recvErrorQueue(control.bytes[0..timestamp.cmsgSpace(timestamp.SCM_TIMESTAMPING_LEN)], sys.MSG_ERRQUEUE | sys.MSG_DONTWAIT),
    );
}

fn countOpenFileDescriptors() usize {
    var n: usize = 0;
    for (0..1024) |fd| {
        if (std.c.fcntl(@intCast(fd), std.c.F.GETFD) != -1) n += 1;
    }
    return n;
}

test "socket_creation_failure_does_not_leak_the_descriptor" {
    // Without a border router, creating the socket fails after it has created the underlying socket.
    const t = fx.topologyWithBorderRouters(&.{});
    defer t.release();
    var network = Network.init(t);
    defer network.deinit();

    const open_before = countOpenFileDescriptors();
    for (0..200) |_| {
        try testing.expectError(error.TopologyInvalid, Socket.create(sys.AF_INET, socket.SOCK_DGRAM, 17, &network));
    }
    try testing.expect(countOpenFileDescriptors() < open_before + 100);
}

// A SCION packet with an empty path, a UDP next header and a 3 byte payload.
const well_formed_packet = [39]u8{
    0x00, 0x00, 0x00, 0x01, 0x11, 0x09, 0x00, 0x03,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00,
    0x00, 0x00, 0x01, 0x21, 0x00, 0x02, 0xff, 0x00,
    0x00, 0x00, 0x02, 0x21, 0x7f, 0x00, 0x00, 0x01,
    0x7f, 0x00, 0x00, 0x01, 0x61, 0x62, 0x63,
};
const well_formed_hdr_len = 36;
const Network = @import("../control_plane/network.zig").Network;

test "socket_receive_skips_malformed_packets" {
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.boundUdp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    const receiver_addr = boundAddress(receiver);
    setReceiveTimeout(receiver, 100);

    // Shorter than the common header.
    try fx.injectPacket(receiver_addr, well_formed_packet[0..5]);

    // The address header is cut off.
    try fx.injectPacket(receiver_addr, well_formed_packet[0..27]);

    // The payload is shorter than announced.
    try fx.injectPacket(receiver_addr, well_formed_packet[0 .. well_formed_packet.len - 1]);

    // The hdr_len is shorter than the headers.
    var bad_hdr_len = well_formed_packet;
    bad_hdr_len[5] = (well_formed_hdr_len - 4) / 4;
    try fx.injectPacket(receiver_addr, &bad_hdr_len);

    // An empty path with a path header.
    var extra_path_header: [well_formed_hdr_len + 4 + 3]u8 = undefined;
    @memcpy(extra_path_header[0..well_formed_hdr_len], well_formed_packet[0..well_formed_hdr_len]);
    extra_path_header[5] = (well_formed_hdr_len + 4) / 4;
    @memset(extra_path_header[well_formed_hdr_len..][0..4], 0xff);
    @memcpy(extra_path_header[well_formed_hdr_len + 4 ..], "abc");
    try fx.injectPacket(receiver_addr, &extra_path_header);

    // All of them are skipped.
    var buf: [16]u8 = undefined;
    try testing.expectError(error.WouldBlock, recv(receiver, &buf, 0));

    // The socket keeps working.
    try testing.expectEqual(2, try sendTo(sender, "ok", receiver_addr, f.ia()));
    try testing.expectEqual(2, recvOk(receiver, &buf).len);
    try testing.expectEqualStrings("ok", buf[0..2]);
}

/// A selector that records how it is called and chooses the first path.
const Recording = struct {
    calls: usize = 0,
    last_current: ?*const Path = null,
    last_chosen: ?*Path = null,
    no_path: bool = false,

    fn select(ctx: ?*anyopaque, paths: *PathCollection, current: ?*const Path) ?*Path {
        const self: *Recording = @ptrCast(@alignCast(ctx.?));
        self.calls += 1;
        self.last_current = current;
        self.last_chosen = if (self.no_path or paths.len() == 0) null else paths.items()[0];
        return self.last_chosen;
    }

    fn selector(self: *Recording) @import("selector.zig").PathSelector {
        return .{ .ctx = self, .func = select };
    }
};

const Connected = struct { client: *Socket, server: *Socket, server_addr: SocketAddr };

/// A client that is connected to a server in the local AS.
fn connectToServer(f: *const Fixture) !Connected {
    const client = f.udp();
    const server = f.boundUdp();
    const server_addr = boundAddress(server);
    setReceiveTimeout(server, 1000);
    try client.connect(server_addr, f.ia());
    return .{ .client = client, .server = server, .server_addr = server_addr };
}

fn sendConnected(client: *Socket, data: []const u8) Error!usize {
    return client.sendMsg(data, .connected, Ia.fromRaw(0), null, 0);
}

fn assertReceived(server: *Socket, message: []const u8) !void {
    var buf: [16]u8 = undefined;
    try testing.expectEqual(message.len, recvOk(server, &buf).len);
    try testing.expectEqualStrings(message, buf[0..message.len]);
}

test "socket_selector_is_asked_for_every_packet" {
    var f = Fixture.init();
    defer f.deinit();
    const c = try connectToServer(&f);
    defer c.client.destroy();
    defer c.server.destroy();

    var selector: Recording = .{};
    c.client.setSelector(selector.selector());
    try testing.expectEqual(0, selector.calls);

    try testing.expectEqual(3, try sendConnected(c.client, "one"));
    try assertReceived(c.server, "one");
    try testing.expectEqual(1, selector.calls);
    try testing.expect(selector.last_current == null);
    const first = selector.last_chosen;
    try testing.expect(first != null);

    // The selector gets the path of the previous packet
    try testing.expectEqual(3, try sendConnected(c.client, "two"));
    try assertReceived(c.server, "two");
    try testing.expectEqual(2, selector.calls);
    try testing.expectEqual(first.?, selector.last_current.?);
}

test "socket_selector_without_a_path" {
    var f = Fixture.init();
    defer f.deinit();
    const c = try connectToServer(&f);
    defer c.client.destroy();
    defer c.server.destroy();

    var selector: Recording = .{ .no_path = true };
    c.client.setSelector(selector.selector());
    try testing.expectError(error.NoPaths, sendConnected(c.client, "one"));
}

test "socket_selector_before_the_connection" {
    var f = Fixture.init();
    defer f.deinit();
    const client = f.udp();
    defer client.destroy();
    const server = f.boundUdp();
    defer server.destroy();
    const server_addr = boundAddress(server);
    setReceiveTimeout(server, 1000);

    var selector: Recording = .{};
    client.setSelector(selector.selector());
    try client.connect(server_addr, f.ia());

    try testing.expectEqual(3, try sendConnected(client, "one"));
    try assertReceived(server, "one");
    try testing.expectEqual(1, selector.calls);
}

test "socket_scmp_error_marks_the_paths_as_down" {
    var f = Fixture.init();
    defer f.deinit();
    const generator = f.scmp();
    defer generator.destroy();
    bindLoopback(generator);
    const c = try connectToServer(&f);
    defer c.client.destroy();
    defer c.server.destroy();
    const client_addr = boundAddress(c.client);
    setReceiveTimeout(c.client, 100);

    // The path of the local AS has no interfaces, so it gets some
    const ia = f.ia();
    const path = c.client.paths.?.items()[0];
    try testing.expect(path.metadata == null);
    const interfaces = try gpa.dupe(PathInterface, &.{ .{ .ia = ia, .id = 4 }, .{ .ia = ia, .id = 5 } });
    path.metadata = .{ .interfaces = interfaces };
    try testing.expect(!path.isDown());

    var message_buf: [20]u8 = undefined;
    const message = externalInterfaceDownMessage(ia, 5, &message_buf);
    try testing.expectEqual(message.len, try sendTo(generator, message, client_addr, ia));

    // There is no callback for SCMP errors, and the buffer is smaller than the error message
    var buf: [4]u8 = undefined;
    try testing.expectError(error.WouldBlock, recv(c.client, &buf, 0));
    try testing.expect(c.client.paths.?.items()[0].isDown());
}

test "socket_failed_connect_keeps_the_destination" {
    var f = Fixture.init();
    defer f.deinit();
    const c = try connectToServer(&f);
    defer c.client.destroy();
    defer c.server.destroy();

    // An IPv6 destination in an IPv4 network
    const other: SocketAddr = .{ .ip = ip6_loopback, .port = 30000 };
    try testing.expectError(error.AddrFamilyMismatch, c.client.connect(other, f.ia()));

    try testing.expectEqual(3, try sendConnected(c.client, "one"));
    try assertReceived(c.server, "one");
}

test "socket_selector_replaces_the_selector" {
    var f = Fixture.init();
    defer f.deinit();
    const c = try connectToServer(&f);
    defer c.client.destroy();
    defer c.server.destroy();

    // The default selector chooses the path of the first packet
    try testing.expectEqual(3, try sendConnected(c.client, "one"));
    try assertReceived(c.server, "one");

    var first: Recording = .{};
    c.client.setSelector(first.selector());
    try testing.expectEqual(3, try sendConnected(c.client, "two"));
    try assertReceived(c.server, "two");
    try testing.expectEqual(1, first.calls);
    try testing.expect(first.last_current != null);

    // The replaced selector is not called anymore
    var second: Recording = .{};
    c.client.setSelector(second.selector());
    try testing.expectEqual(5, try sendConnected(c.client, "three"));
    try assertReceived(c.server, "three");
    try testing.expectEqual(1, first.calls);
    try testing.expectEqual(1, second.calls);
    try testing.expectEqual(first.last_chosen.?, second.last_current.?);
}

test "socket_selector_survives_a_refresh" {
    var f = Fixture.init();
    defer f.deinit();
    const c = try connectToServer(&f);
    defer c.client.destroy();
    defer c.server.destroy();

    var selector: Recording = .{};
    c.client.setSelector(selector.selector());
    try testing.expectEqual(3, try sendConnected(c.client, "one"));
    try assertReceived(c.server, "one");

    // Setting the policy of a connected socket fetches the paths again
    try c.client.setPolicy(policy.least_hops);
    try testing.expectEqual(3, try sendConnected(c.client, "two"));
    try assertReceived(c.server, "two");

    // The current path is the same path in the new paths
    try testing.expectEqual(2, selector.calls);
    try testing.expectEqual(c.client.paths.?.items()[0], selector.last_current.?);
}

test "socket_selector_recovers_from_no_path" {
    var f = Fixture.init();
    defer f.deinit();
    const c = try connectToServer(&f);
    defer c.client.destroy();
    defer c.server.destroy();

    var selector: Recording = .{ .no_path = true };
    c.client.setSelector(selector.selector());
    try testing.expectError(error.NoPaths, sendConnected(c.client, "one"));

    selector.no_path = false;
    try testing.expectEqual(3, try sendConnected(c.client, "two"));
    try assertReceived(c.server, "two");
    try testing.expectEqual(2, selector.calls);
}

test "socket_selector_not_used_unconnected" {
    var f = Fixture.init();
    defer f.deinit();
    const client = f.udp();
    defer client.destroy();
    const server = f.boundUdp();
    defer server.destroy();
    const server_addr = boundAddress(server);
    setReceiveTimeout(server, 1000);

    var selector: Recording = .{};
    client.setSelector(selector.selector());

    try testing.expectEqual(3, try sendTo(client, "one", server_addr, f.ia()));
    try assertReceived(server, "one");
    try testing.expectEqual(0, selector.calls);
}

test "socket_selector_not_used_with_path" {
    var f = Fixture.init();
    defer f.deinit();
    const c = try connectToServer(&f);
    defer c.client.destroy();
    defer c.server.destroy();

    var selector: Recording = .{};
    c.client.setSelector(selector.selector());

    // A packet with a path of its own does not need the selector
    var path = try c.client.paths.?.items()[0].clone();
    defer path.deinit();
    try testing.expectEqual(3, try c.client.sendMsg("one", .{ .addr = c.server_addr }, f.ia(), &path, 0));
    try assertReceived(c.server, "one");
    try testing.expectEqual(0, selector.calls);
}

test "socket_border_router_without_ifid_is_found_for_any_interface" {
    // The source address determination uses an arbitrary border router.
    const t = fx.topologyWithBorderRouters(&.{.{ .ifid = 7, .addr = loopbackAddr(30042) }});
    defer t.release();
    var network = Network.init(t);
    defer network.deinit();
    const sock = try Socket.create(sys.AF_INET, socket.SOCK_DGRAM, 17, &network);
    defer sock.destroy();
    try testing.expectEqual(try Ia.parse("1-ff00:0:110"), try sock.localIa());
}

// ---------------------------------------------------------------------------------------------------------------
// The tests that csnet added with the path cache and the zero-allocation send and receive

// The policy is applied when the paths are fetched, so it counts the fetches.
test "socket_sendto_fetches_the_paths_once" {
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.udp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    const receiver_addr = boundAddress(receiver);

    var calls: usize = 0;
    try sender.setPolicy(.{ .ctx = &calls, .func = countingPolicy });
    for (0..3) |_| try testing.expectEqual(5, try sendTo(sender, "hello", receiver_addr, f.ia()));
    try testing.expectEqual(1, calls);
}

test "socket_policy_drops_the_cached_paths" {
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.udp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    const receiver_addr = boundAddress(receiver);

    var calls: usize = 0;
    try sender.setPolicy(.{ .ctx = &calls, .func = countingPolicy });
    try testing.expectEqual(5, try sendTo(sender, "hello", receiver_addr, f.ia()));
    try sender.setPolicy(.{ .ctx = &calls, .func = countingPolicy });
    try testing.expectEqual(5, try sendTo(sender, "hello", receiver_addr, f.ia()));
    try testing.expectEqual(2, calls);
}

// Longer than the head buffer of a receive, so the data continues in the buffers of the caller.
const LONG_DATA_LEN = 3000;

fn longData() [LONG_DATA_LEN]u8 {
    var data: [LONG_DATA_LEN]u8 = undefined;
    for (&data, 0..) |*b, i| b.* = @intCast(i % 251);
    return data;
}

// A packet that is much longer than the buffer is truncated, not dropped.
test "socket_receive_truncates_a_long_packet" {
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.boundUdp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    const receiver_addr = boundAddress(receiver);
    setReceiveTimeout(receiver, 1000);

    const data = longData();
    try testing.expectEqual(data.len, try sendTo(sender, &data, receiver_addr, f.ia()));

    var buf: [16]u8 = undefined;
    const iov = [_]sys.iovec{.{ .base = &buf, .len = buf.len }};
    const msg = try receiver.recvMsg(&iov, null, 0, null);
    try testing.expectEqual(buf.len, msg.len);
    try testing.expectEqualSlices(u8, data[0..buf.len], &buf);
    try testing.expect(msg.msg_flags & sys.MSG_TRUNC != 0);
}

// The buffers are parts of one array, so the data that is received in them can be compared at once.
fn receiveLongDataIntoBuffers(buffer_lens: []const usize, expected_len: usize, expected_truncated: bool) !void {
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.boundUdp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    const receiver_addr = boundAddress(receiver);
    setReceiveTimeout(receiver, 1000);

    const data = longData();
    try testing.expectEqual(data.len, try sendTo(sender, &data, receiver_addr, f.ia()));

    var buf: [LONG_DATA_LEN + 100]u8 = @splat(0);
    var iov: [4]sys.iovec = undefined;
    var offset: usize = 0;
    for (buffer_lens, 0..) |len, i| {
        iov[i] = .{ .base = buf[offset..].ptr, .len = len };
        offset += len;
    }
    const msg = try receiver.recvMsg(iov[0..buffer_lens.len], null, 0, null);
    try testing.expectEqual(expected_len, msg.len);
    try testing.expectEqualSlices(u8, data[0..expected_len], buf[0..expected_len]);
    try testing.expectEqual(expected_truncated, msg.msg_flags & sys.MSG_TRUNC != 0);
}

test "socket_receive_long_data_into_several_buffers" {
    try receiveLongDataIntoBuffers(&.{ 7, 0, 1000, LONG_DATA_LEN + 100 - 1007 }, LONG_DATA_LEN, false);
}

test "socket_receive_truncates_several_buffers" {
    try receiveLongDataIntoBuffers(&.{ 7, 1000, 993 }, 2000, true);
}

test "socket_receive_too_many_buffers" {
    var f = Fixture.init();
    defer f.deinit();
    const receiver = f.boundUdp();
    defer receiver.destroy();

    var data: [1]u8 = undefined;
    var iov: [socket.IOV_MAX + 1]sys.iovec = undefined;
    for (&iov) |*v| v.* = .{ .base = &data, .len = 0 };
    try testing.expectError(error.MsgTooLarge, receiver.recvMsg(&iov, null, sys.MSG_DONTWAIT, null));
}

// The buffers of a message are sent from where they are, in one packet.
test "socket_sendmsg_gathers_the_buffers" {
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.udp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    const receiver_addr = boundAddress(receiver);
    setReceiveTimeout(receiver, 1000);

    const iov = [_]sys.iovec_const{ .{ .base = "he", .len = 2 }, .{ .base = "", .len = 0 }, .{ .base = "llo", .len = 3 } };
    try testing.expectEqual(5, try sender.sendMsgV(&iov, .{ .addr = receiver_addr }, f.ia(), null, 0));

    var buf: [16]u8 = undefined;
    try testing.expectEqual(5, recvOk(receiver, &buf).len);
    try testing.expectEqualStrings("hello", buf[0..5]);
}

test "socket_sendmsg_too_many_buffers" {
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.udp();
    defer sender.destroy();

    var iov: [socket.IOV_MAX + 1]sys.iovec_const = undefined;
    for (&iov) |*v| v.* = .{ .base = "x", .len = 0 };
    try testing.expectError(error.MsgTooLarge, sender.sendMsgV(&iov, .{ .addr = loopbackAddr(30000) }, f.ia(), null, 0));
}

/// Adds the message of a raw packet, with its checksum, to the checksum. The result is 0 if the checksum is correct.
fn verifyChecksum(buf: []const u8) !u16 {
    const packet = try Packet.deserialize(buf);
    try testing.expectEqual(buf.len, packet.len());
    var checksum = Checksum.init(&packet, packet.payload_len, packet.next_hdr);
    checksum.add(packet.payload);
    return checksum.finish();
}

/// Sets the checksum of a raw packet that a test changed, so that only the change makes it invalid.
fn refreshChecksum(buf: []u8) !void {
    const packet = try Packet.deserialize(buf);
    const offset = packet.hdrLen() + @as(usize, if (packet.next_hdr == @backingInt(socket.Proto.udp)) 6 else 2);
    const field = buf[offset..][0..2];
    std.mem.writeInt(u16, field, 0, .big);
    var checksum = Checksum.init(&packet, packet.payload_len, packet.next_hdr);
    checksum.add(packet.payload);
    std.mem.writeInt(u16, field, checksum.finish(), .big);
}

test "socket_connected_ignores_other_ases" {
    var f = Fixture.init();
    defer f.deinit();
    const peer = f.boundUdp();
    defer peer.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    const peer_addr = boundAddress(peer);
    const receiver_addr = boundAddress(receiver);
    const local_ia = f.ia();
    setReceiveTimeout(receiver, 100);
    try receiver.connect(peer_addr, local_ia);

    // Capture a valid packet so that only the source IA differs in the rejected packet.
    try testing.expectEqual(4, try sendTo(peer, "peer", receiver_addr, local_ia));
    var packet: [128]u8 = undefined;
    const length = sys.recvFd(receiver.fd, &packet, packet.len, 0);
    try testing.expect(length >= well_formed_hdr_len);
    std.mem.writeInt(u64, packet[packet_mod.CMN_HDR_LEN + 8 ..][0..8], local_ia.raw() + 1, .big);
    try refreshChecksum(packet[0..@intCast(length)]);
    try fx.injectPacket(receiver_addr, packet[0..@intCast(length)]);

    try testing.expectEqual(4, try sendTo(peer, "peer", receiver_addr, local_ia));
    var buf: [16]u8 = undefined;
    const msg = try recv(receiver, &buf, 0);
    try testing.expectEqual(4, msg.len);
    try testing.expectEqual(local_ia, msg.src_ia);
    try testing.expectEqualStrings("peer", buf[0..4]);
    try testing.expectError(error.WouldBlock, recv(receiver, &buf, sys.MSG_DONTWAIT));
}

test "socket_peek_skips_ignored_packets" {
    var f = Fixture.init();
    defer f.deinit();
    const peer = f.boundUdp();
    defer peer.destroy();
    const stranger = f.boundUdp();
    defer stranger.destroy();
    const generator = f.scmp();
    defer generator.destroy();
    bindLoopback(generator);
    const receiver = f.boundUdp();
    defer receiver.destroy();
    const peer_addr = boundAddress(peer);
    const receiver_addr = boundAddress(receiver);
    const local_ia = f.ia();
    setReceiveTimeout(receiver, 100);
    try receiver.connect(peer_addr, local_ia);
    var record: ErrorRecord = .{};
    receiver.setScmpErrorHandler(.{ .ctx = &record, .func = recordError });

    // A malformed packet, a packet from another sender and an SCMP error are ignored.
    try fx.injectPacket(receiver_addr, well_formed_packet[0..5]);
    try testing.expectEqual(5, try sendTo(stranger, "other", receiver_addr, local_ia));
    // A destination unreachable error with a 2 byte quoted packet.
    const err_msg = [_]u8{ 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xaa, 0xbb };
    try testing.expectEqual(err_msg.len, try sendTo(generator, &err_msg, receiver_addr, local_ia));
    try testing.expectEqual(4, try sendTo(peer, "peer", receiver_addr, local_ia));

    // Peeking skips the ignored packets and leaves the packet of the peer queued.
    var buf: [16]u8 = undefined;
    try testing.expectEqual(4, (try recv(receiver, &buf, sys.MSG_PEEK | sys.MSG_DONTWAIT)).len);
    try testing.expectEqualStrings("peer", buf[0..4]);
    try testing.expectEqual(4, (try recv(receiver, &buf, sys.MSG_PEEK)).len);
    try testing.expectEqualStrings("peer", buf[0..4]);
    try testing.expectEqual(4, (try recv(receiver, &buf, 0)).len);
    try testing.expectEqualStrings("peer", buf[0..4]);
    try testing.expectEqual(1, record.count);

    // Peeking at only ignored packets consumes them.
    try fx.injectPacket(receiver_addr, well_formed_packet[0..5]);
    try testing.expectEqual(err_msg.len, try sendTo(generator, &err_msg, receiver_addr, local_ia));
    try testing.expectError(error.WouldBlock, recv(receiver, &buf, sys.MSG_PEEK));
    try testing.expectError(error.WouldBlock, recv(receiver, &buf, sys.MSG_DONTWAIT));
    try testing.expectEqual(2, record.count);
}

/// Captures a packet from a sender to a receiver at the underlying socket of the receiver.
fn capturePacket(sender: *Socket, receiver: *Socket, data: []const u8, dst_ia: Ia, packet: []u8) ![]u8 {
    try testing.expectEqual(data.len, try sendTo(sender, data, boundAddress(receiver), dst_ia));
    const length = sys.recvFd(receiver.fd, packet.ptr, packet.len, 0);
    try testing.expect(length >= well_formed_hdr_len);
    return packet[0..@intCast(length)];
}

/// Injects changed packets, then sends a valid one, which is the only one that is received.
fn expectOnlyValidPacketReceived(sender: *Socket, receiver: *Socket, local_ia: Ia) !void {
    try testing.expectEqual(2, try sendTo(sender, "ok", boundAddress(receiver), local_ia));
    var buf: [16]u8 = undefined;
    try testing.expectEqual(2, (try recv(receiver, &buf, 0)).len);
    try testing.expectEqualStrings("ok", buf[0..2]);
    try testing.expectError(error.WouldBlock, recv(receiver, &buf, sys.MSG_DONTWAIT));
}

test "socket_udp_checksum_is_sent" {
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.boundUdp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    setReceiveTimeout(receiver, 1000);

    // Odd and even lengths
    for ([_][]const u8{ "", "a", "hello", "hello!" }) |data| {
        var packet: [128]u8 = undefined;
        const captured = try capturePacket(sender, receiver, data, f.ia(), &packet);
        try testing.expectEqual(0, try verifyChecksum(captured));
    }
}

test "socket_udp_checksum_of_several_buffers" {
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.udp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    setReceiveTimeout(receiver, 1000);

    const iov = [_]sys.iovec_const{ .{ .base = "hel", .len = 3 }, .{ .base = "lo!", .len = 3 } };
    try testing.expectEqual(6, try sender.sendMsgV(&iov, .{ .addr = boundAddress(receiver) }, f.ia(), null, 0));

    var packet: [128]u8 = undefined;
    const length = sys.recvFd(receiver.fd, &packet, packet.len, 0);
    try testing.expect(length > 0);
    try testing.expectEqual(0, try verifyChecksum(packet[0..@intCast(length)]));
}

// The checksum of an SCMP message is in the buffers of the caller, which are not changed. The header of the message
// can be split over them.
test "socket_scmp_checksum_is_sent" {
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.scmp();
    defer sender.destroy();
    const receiver = f.scmp();
    defer receiver.destroy();
    bindLoopback(sender);
    bindLoopback(receiver);
    setReceiveTimeout(receiver, 1000);

    const data = [_]u8{ 1, 2, 3 };
    const echo: scmp.ScmpEcho = .{ .kind = .echo_request, .id = 7, .seqno = 3, .data = &data };
    var request: [scmp.SCMP_ECHO_HDR_LEN + data.len]u8 = undefined;
    try echo.serialize(&request);
    request[2] = 0xde;
    request[3] = 0xad;
    const original = request;

    const iov = [_]sys.iovec_const{
        .{ .base = &request, .len = 1 },
        .{ .base = request[1..], .len = 0 },
        .{ .base = request[1..], .len = 2 },
        .{ .base = request[3..], .len = request.len - 3 },
    };
    try testing.expectEqual(request.len, try sender.sendMsgV(&iov, .{ .addr = boundAddress(receiver) }, f.ia(), null, 0));
    try testing.expectEqualSlices(u8, &original, &request);

    var packet: [128]u8 = undefined;
    const length: usize = @intCast(sys.recvFd(receiver.fd, &packet, packet.len, 0));
    try testing.expect(length > request.len);
    try testing.expectEqual(0, try verifyChecksum(packet[0..length]));

    // Only the checksum differs from the message of the caller
    const message = packet[length - request.len .. length];
    try testing.expectEqualSlices(u8, request[0..2], message[0..2]);
    try testing.expectEqualSlices(u8, request[4..], message[4..]);
}

test "socket_scmp_message_shorter_than_header" {
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.scmp();
    defer sender.destroy();
    const receiver = f.scmp();
    defer receiver.destroy();
    bindLoopback(receiver);

    const message = [_]u8{ 0x80, 0x00, 0x00 };
    try testing.expectError(error.PacketFieldInvalid, sendTo(sender, &message, boundAddress(receiver), f.ia()));
}

test "socket_ignores_wrong_checksums" {
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.boundUdp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    const receiver_addr = boundAddress(receiver);
    const local_ia = f.ia();
    setReceiveTimeout(receiver, 1000);

    var buf: [128]u8 = undefined;
    const packet = try capturePacket(sender, receiver, "data", local_ia, &buf);

    // A changed byte of the data
    var changed: [128]u8 = undefined;
    @memcpy(changed[0..packet.len], packet);
    changed[packet.len - 1] ^= 0x01;
    try fx.injectPacket(receiver_addr, changed[0..packet.len]);

    // No checksum, as earlier versions sent. It is in the UDP header, before the 4 bytes of data.
    @memcpy(changed[0..packet.len], packet);
    std.mem.writeInt(u16, changed[packet.len - 4 - UDP_HDR_LEN + 6 ..][0..2], 0, .big);
    try fx.injectPacket(receiver_addr, changed[0..packet.len]);

    try expectOnlyValidPacketReceived(sender, receiver, local_ia);
}

// An SCMP error with a wrong checksum does not reach the handler.
test "socket_ignores_wrong_scmp_checksums" {
    var f = Fixture.init();
    defer f.deinit();
    const generator = f.scmp();
    defer generator.destroy();
    const sock = f.udp();
    defer sock.destroy();
    bindLoopback(generator);
    bindLoopback(sock);
    const sock_addr = boundAddress(sock);
    setReceiveTimeout(sock, 1000);

    var record: ErrorRecord = .{};
    sock.setScmpErrorHandler(.{ .ctx = &record, .func = recordError });

    const err = [_]u8{ 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xaa, 0xbb };
    try testing.expectEqual(err.len, try sendTo(generator, &err, sock_addr, f.ia()));
    var packet: [128]u8 = undefined;
    const length: usize = @intCast(sys.recvFd(sock.fd, &packet, packet.len, 0));
    try testing.expect(length > 0);
    packet[length - 1] ^= 0x01;
    try fx.injectPacket(sock_addr, packet[0..length]);

    var buf: [16]u8 = undefined;
    try testing.expectError(error.WouldBlock, recv(sock, &buf, sys.MSG_DONTWAIT));
    try testing.expectEqual(0, record.count);
}

test "socket_ignores_other_destination_ases" {
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.boundUdp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    const receiver_addr = boundAddress(receiver);
    const local_ia = f.ia();
    setReceiveTimeout(receiver, 1000);

    var buf: [128]u8 = undefined;
    const packet = try capturePacket(sender, receiver, "data", local_ia, &buf);
    std.mem.writeInt(u64, packet[packet_mod.CMN_HDR_LEN..][0..8], local_ia.raw() + 1, .big);
    try refreshChecksum(packet);
    try testing.expectEqual(0, try verifyChecksum(packet));
    try fx.injectPacket(receiver_addr, packet);

    try expectOnlyValidPacketReceived(sender, receiver, local_ia);
}

test "socket_ignores_unknown_versions" {
    var f = Fixture.init();
    defer f.deinit();
    const sender = f.boundUdp();
    defer sender.destroy();
    const receiver = f.boundUdp();
    defer receiver.destroy();
    const receiver_addr = boundAddress(receiver);
    const local_ia = f.ia();
    setReceiveTimeout(receiver, 1000);

    // The version is not covered by the checksum
    var buf: [128]u8 = undefined;
    const packet = try capturePacket(sender, receiver, "data", local_ia, &buf);
    packet[0] |= 0x10;
    try fx.injectPacket(receiver_addr, packet);

    try expectOnlyValidPacketReceived(sender, receiver, local_ia);
}

test "socket_open_send_recv_and_options" {
    var f = Fixture.init();
    defer f.deinit();

    const scmp_sock = try Socket.open(.inet, .scmp, &f.network);
    defer scmp_sock.destroy();
    try testing.expectEqual(socket.Proto.scmp, scmp_sock.protocol);
    try testing.expectError(error.NetworkAddrFamilyMismatch, Socket.open(.inet6, .udp, &f.network));

    const server = try Socket.open(.inet, .udp, &f.network);
    defer server.destroy();
    bindLoopback(server);
    try server.setOption(sys.SOL_SOCKET, std.c.SO.RCVTIMEO, sys.timeval{ .sec = 1, .usec = 0 });
    try testing.expectEqual(1, (try server.getOption(sys.timeval, sys.SOL_SOCKET, std.c.SO.RCVTIMEO)).sec);
    server.setDebug(true);
    try testing.expectEqual(1, try server.getOption(c_int, sys.SOL_SOCKET, socket.SCION_SO_DEBUG));
    server.setDebug(false);

    const client = try Socket.open(.inet, .udp, &f.network);
    defer client.destroy();
    try testing.expectError(error.NotConnected, client.send("x"));
    try client.connect(boundAddress(server), f.ia());
    try client.setOption(sys.SOL_SOCKET, std.c.SO.RCVTIMEO, sys.timeval{ .sec = 1, .usec = 0 });
    try testing.expectEqual(4, try client.send("ping"));

    // The server answers over the reversed path of the packet
    var buf: [16]u8 = undefined;
    var path = try Path.initReceiving(Ia.fromRaw(0));
    defer path.deinit();
    const msg = try server.recvFrom(&buf, &path);
    try testing.expectEqualStrings("ping", buf[0..msg.len]);
    try testing.expectEqual(f.ia(), msg.src_ia);
    try path.reverse();
    try testing.expectEqual(4, try server.sendTo("pong", msg.src, msg.src_ia, &path));
    try testing.expectEqual(4, try client.recv(&buf));
    try testing.expectEqualStrings("pong", buf[0..4]);

    // Without a network, a socket needs a path to send
    const networkless = try Socket.open(.inet, .udp, null);
    defer networkless.destroy();
    try testing.expectError(error.NetworkUnknown, networkless.send("x"));
}
