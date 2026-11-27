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

//! C API: SCMP messages. Owner: SOCKET.
//!
//! Exports (include/scion/scion_scmp.h): scion_scmp_error_str, scion_scmp_error_print, scion_scmp_echo_len,
//! scion_scmp_echo_serialize, scion_scmp_echo_deserialize,
//! scion_scmp_traceroute_serialize, scion_scmp_traceroute_deserialize. (The other SCMP helpers of csnet,
//! `scion_scmp_get_type` and friends, are internal in csnet since commit 990cc9d: not exported.)
//!
//! Also pub (for capi/socket.zig):
//!     pub fn adaptHandler(handler: *const types.ScionScmpErrorHandler) ScmpErrorHandler
//! Nothing is copied: the data of a deserialized echo points into the buffer it was deserialized from (csnet since
//! the zero-allocation receive, which also removed `scion_scmp_echo_free_members`).

const std = @import("std");
const sys = @import("../sys.zig");
const errors = @import("../error.zig");
const Error = errors.Error;
const Ia = @import("../ia.zig").Ia;
const types = @import("types.zig");
const scmp = @import("../data_plane/scmp.zig");

const ScmpType = scmp.ScmpType;
const ScmpError = scmp.ScmpError;

fn bytes(ptr: ?[*]const u8, len: usize) []const u8 {
    return if (len == 0) &.{} else ptr.?[0..len];
}

fn bytesMut(ptr: ?[*]u8, len: usize) []u8 {
    return if (len == 0) &.{} else ptr.?[0..len];
}

fn typeOf(t: u32) ScmpType {
    return @fromBackingInt(@intCast(@as(u8, @truncate(t))));
}

/// The C error message as a `ScmpError`; the quoted packet is borrowed from the C struct.
pub fn errorFromC(e: *const types.ScionScmpError) ScmpError {
    const kind: ScmpType = if (e.type > 255) @fromBackingInt(@intCast(0)) else typeOf(e.type);
    const info: scmp.ScmpErrorInfo = switch (kind) {
        .packet_too_big => .{ .packet_too_big = .{ .mtu = e.info.packet_too_big.mtu } },
        .parameter_problem => .{ .parameter_problem = .{ .pointer = e.info.parameter_problem.pointer } },
        .external_interface_down => .{ .external_interface_down = .{
            .ia = Ia.fromRaw(e.info.external_interface_down.ia),
            .interface = e.info.external_interface_down.interface,
        } },
        .internal_connectivity_down => .{ .internal_connectivity_down = .{
            .ia = Ia.fromRaw(e.info.internal_connectivity_down.ia),
            .ingress_interface = e.info.internal_connectivity_down.ingress_interface,
            .egress_interface = e.info.internal_connectivity_down.egress_interface,
        } },
        else => .none,
    };
    return .{ .kind = kind, .code = e.code, .info = info, .packet = bytes(e.packet, e.packet_length) };
}

/// The `ScmpError` as a C struct. The quoted packet is borrowed from `e` and not owned by the C struct.
pub fn errorToC(e: *const ScmpError) types.ScionScmpError {
    var c = std.mem.zeroes(types.ScionScmpError);
    c.type = @backingInt(e.kind);
    c.code = e.code;
    switch (e.info) {
        .none => {},
        .packet_too_big => |i| c.info.packet_too_big = .{ .mtu = i.mtu },
        .parameter_problem => |i| c.info.parameter_problem = .{ .pointer = i.pointer },
        .external_interface_down => |i| c.info.external_interface_down = .{ .ia = i.ia.raw(), .interface = i.interface },
        .internal_connectivity_down => |i| c.info.internal_connectivity_down = .{
            .ia = i.ia.raw(),
            .ingress_interface = i.ingress_interface,
            .egress_interface = i.egress_interface,
        },
    }
    c.packet = if (e.packet.len == 0) null else e.packet.ptr;
    c.packet_length = @intCast(e.packet.len);
    return c;
}

fn doNothing(_: ?*anyopaque, _: *const ScmpError) void {}

fn callC(ctx: ?*anyopaque, err: *const ScmpError) void {
    const c: *const types.ScionScmpErrorHandler = @ptrCast(@alignCast(ctx.?));
    const func = c.func orelse return;
    const c_error = errorToC(err);
    func(&c_error, c.ctx);
}

/// Adapts a C SCMP error handler: it keeps pointing to the C struct (the socket owns a copy, `Socket.c_error_handler`)
/// and converts every error to the C struct. A handler without function does nothing.
pub fn adaptHandler(handler: *const types.ScionScmpErrorHandler) scmp.ScmpErrorHandler {
    if (handler.func == null) return .{ .func = doNothing };
    return .{ .ctx = @constCast(handler), .func = callC };
}

// ---- echo ----

export fn scion_scmp_echo_len(scmp_echo: *const types.ScionScmpEcho) callconv(.c) u16 {
    return @as(u16, scmp.SCMP_ECHO_HDR_LEN) +% scmp_echo.data_length;
}

export fn scion_scmp_echo_serialize(scmp_echo: *const types.ScionScmpEcho, buf: ?[*]u8, buf_len: u16) callconv(.c) c_int {
    const echo: scmp.ScmpEcho = .{
        .kind = typeOf(scmp_echo.type),
        .id = scmp_echo.id,
        .seqno = scmp_echo.seqno,
        .data = bytes(scmp_echo.data, scmp_echo.data_length),
    };
    return errors.toCode(echo.serialize(bytesMut(buf, buf_len)));
}

export fn scion_scmp_echo_deserialize(buf: ?[*]const u8, buf_len: u16, scmp_echo: *types.ScionScmpEcho) callconv(.c) c_int {
    const echo = scmp.ScmpEcho.deserialize(bytes(buf, buf_len)) catch |e| return errors.code(e);
    scmp_echo.* = .{
        .type = @backingInt(echo.kind),
        .id = echo.id,
        .seqno = echo.seqno,
        // The data is not copied, it points into the buffer
        .data = if (echo.data.len > 0) echo.data.ptr else null,
        .data_length = @intCast(echo.data.len),
    };
    return 0;
}

// ---- traceroute ----

export fn scion_scmp_traceroute_serialize(scmp_traceroute: *const types.ScionScmpTraceroute, buf: ?[*]u8, buf_len: usize) callconv(.c) c_int {
    const t: scmp.ScmpTraceroute = .{
        .kind = typeOf(scmp_traceroute.type),
        .id = scmp_traceroute.id,
        .seqno = scmp_traceroute.seqno,
        .ia = Ia.fromRaw(scmp_traceroute.ia),
        .interface = scmp_traceroute.interface,
    };
    return errors.toCode(t.serialize(bytesMut(buf, buf_len)));
}

export fn scion_scmp_traceroute_deserialize(buf: ?[*]const u8, buf_len: usize, scmp_traceroute: *types.ScionScmpTraceroute) callconv(.c) c_int {
    const t = scmp.ScmpTraceroute.deserialize(bytes(buf, buf_len)) catch |e| return errors.code(e);
    scmp_traceroute.* = .{
        .type = @backingInt(t.kind),
        .id = t.id,
        .seqno = t.seqno,
        .ia = t.ia.raw(),
        .interface = t.interface,
    };
    return 0;
}

// ---- errors ----

/// Copies a string into a C buffer like `snprintf` does: truncated and always terminated if the buffer is not empty.
/// Returns 0 if everything fit, `SCION_ERR_BUF_TOO_SMALL` otherwise.
fn writeStr(s: []const u8, buf: ?[*]u8, buf_len: usize) c_int {
    if (buf_len > 0) {
        const n = @min(s.len, buf_len - 1);
        @memcpy(buf.?[0..n], s[0..n]);
        buf.?[n] = 0;
    }
    return if (s.len < buf_len) 0 else errors.code(error.BufTooSmall);
}

export fn scion_scmp_error_str(scmp_error: *const types.ScionScmpError, buf: ?[*]u8, buf_len: usize) callconv(.c) c_int {
    var text: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&text);
    errorFromC(scmp_error).write(&w) catch {};
    return writeStr(w.buffered(), buf, buf_len);
}

export fn scion_scmp_error_print(scmp_error: *const types.ScionScmpError) callconv(.c) void {
    var buf: [scmp.SCMP_ERROR_STRLEN]u8 = undefined;
    if (scion_scmp_error_str(scmp_error, &buf, buf.len) == 0) {
        sys.print("{s}\n", .{std.mem.sliceTo(&buf, 0)});
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Tests: the C API of the SCMP messages (csnet: test_scmp.c, the tests of the C buffer handling) and the conversion
// of errors between Zig and C.

fn packetTooBig(mtu: u16) types.ScionScmpError {
    var e = std.mem.zeroes(types.ScionScmpError);
    e.type = 2;
    e.info.packet_too_big = .{ .mtu = mtu };
    return e;
}

test "scmp_error_str_buffer_too_small" {
    const e = packetTooBig(1280);
    const text = "SCMP error: packet too big, MTU 1280";

    // Fits exactly
    var buf: [text.len + 1]u8 = undefined;
    try std.testing.expectEqual(0, scion_scmp_error_str(&e, &buf, buf.len));
    try std.testing.expectEqualStrings(text, std.mem.sliceTo(&buf, 0));

    // Does not fit: truncated but terminated, and the error code says so
    var small: [10]u8 = undefined;
    try std.testing.expectEqual(errors.code(error.BufTooSmall), scion_scmp_error_str(&e, &small, small.len));
    try std.testing.expectEqualStrings(text[0..9], std.mem.sliceTo(&small, 0));

    // An empty buffer is not written to
    try std.testing.expectEqual(errors.code(error.BufTooSmall), scion_scmp_error_str(&e, null, 0));
}

test "deserialize_scmp_echo_does_not_copy" {
    const buf = [_]u8{ 0x80, 0, 0, 0, 0, 1, 0, 2, 9, 8 };
    var echo: types.ScionScmpEcho = undefined;
    try std.testing.expectEqual(0, scion_scmp_echo_deserialize(&buf, buf.len, &echo));
    try std.testing.expectEqual(2, echo.data_length);
    // The data is not copied
    try std.testing.expectEqual(@as([*]const u8, &buf) + 8, echo.data.?);
}

test "scmp_error_c_conversion_round_trip" {
    const bytes_in = [_]u8{
        0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00, 0x00, 0x00, 0x01, 0x11, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xaa,
    };
    const err = try ScmpError.deserialize(&bytes_in);
    const c = errorToC(&err);
    try std.testing.expectEqual(6, c.type);
    try std.testing.expectEqual(0x1ff0000000111, c.info.internal_connectivity_down.ia);
    try std.testing.expectEqual(1, c.info.internal_connectivity_down.ingress_interface);
    try std.testing.expectEqual(2, c.info.internal_connectivity_down.egress_interface);
    try std.testing.expectEqual(1, c.packet_length);
    const back = errorFromC(&c);
    try std.testing.expectEqual(err.kind, back.kind);
    try std.testing.expectEqualDeep(err.info, back.info);
    try std.testing.expectEqualSlices(u8, err.packet, back.packet);
}

test "scmp_error_str_through_the_c_api" {
    var e = std.mem.zeroes(types.ScionScmpError);
    e.type = 1;
    e.code = 4;
    var buf: [scmp.SCMP_ERROR_STRLEN]u8 = undefined;
    try std.testing.expectEqual(0, scion_scmp_error_str(&e, &buf, buf.len));
    try std.testing.expectEqualStrings("SCMP error: destination unreachable (port unreachable)", std.mem.sliceTo(&buf, 0));
}

test "scmp_echo_through_the_c_api" {
    var echo: types.ScionScmpEcho = .{ .type = 128, .id = 7, .seqno = 9, .data = "abc", .data_length = 3 };
    try std.testing.expectEqual(11, scion_scmp_echo_len(&echo));
    var buf: [11]u8 = undefined;
    try std.testing.expectEqual(0, scion_scmp_echo_serialize(&echo, &buf, buf.len));
    try std.testing.expectEqual(errors.code(error.BufTooSmall), scion_scmp_echo_serialize(&echo, &buf, 10));

    var out: types.ScionScmpEcho = undefined;
    try std.testing.expectEqual(0, scion_scmp_echo_deserialize(&buf, buf.len, &out));
    try std.testing.expectEqual(128, out.type);
    try std.testing.expectEqual(7, out.id);
    try std.testing.expectEqual(9, out.seqno);
    try std.testing.expectEqualStrings("abc", out.data.?[0..out.data_length]);
}

test "scmp_traceroute_through_the_c_api" {
    const t: types.ScionScmpTraceroute = .{ .type = 131, .id = 7, .seqno = 9, .ia = 0x0001ff0000000111, .interface = 42 };
    var buf: [scmp.SCMP_TRACEROUTE_LEN]u8 = undefined;
    try std.testing.expectEqual(0, scion_scmp_traceroute_serialize(&t, &buf, buf.len));
    try std.testing.expectEqual(errors.code(error.BufTooSmall), scion_scmp_traceroute_serialize(&t, &buf, buf.len - 1));
    var out: types.ScionScmpTraceroute = undefined;
    try std.testing.expectEqual(0, scion_scmp_traceroute_deserialize(&buf, buf.len, &out));
    try std.testing.expectEqual(t.ia, out.ia);
    try std.testing.expectEqual(42, out.interface);
    buf[0] = 0x80;
    try std.testing.expectEqual(errors.code(error.PacketFieldInvalid), scion_scmp_traceroute_deserialize(&buf, buf.len, &out));
}

var handler_calls: usize = 0;
var handler_last_type: u32 = 0;
var handler_last_mtu: u16 = 0;

fn testHandler(e: *const types.ScionScmpError, ctx: ?*anyopaque) callconv(.c) void {
    const counter: *usize = @ptrCast(@alignCast(ctx.?));
    counter.* += 1;
    handler_calls += 1;
    handler_last_type = e.type;
    if (e.type == 2) handler_last_mtu = e.info.packet_too_big.mtu;
}

test "c_error_handler_gets_the_converted_error" {
    var counter: usize = 0;
    handler_calls = 0;
    const c: types.ScionScmpErrorHandler = .{ .func = testHandler, .ctx = &counter };
    const h = adaptHandler(&c);
    const err: ScmpError = .{ .kind = .packet_too_big, .info = .{ .packet_too_big = .{ .mtu = 1400 } } };
    h.func(h.ctx, &err);
    try std.testing.expectEqual(1, counter);
    try std.testing.expectEqual(2, handler_last_type);
    try std.testing.expectEqual(1400, handler_last_mtu);

    // A handler without function does nothing
    const none: types.ScionScmpErrorHandler = .{ .func = null, .ctx = null };
    const nh = adaptHandler(&none);
    nh.func(nh.ctx, &err);
    try std.testing.expectEqual(1, counter);
}
