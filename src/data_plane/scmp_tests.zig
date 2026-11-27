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

//! The tests of `scmp.zig` (csnet: tests/unit/data_plane/test_scmp.c). The two C tests of the buffer handling of the
//! C API (`test_scmp_error_str_buffer_too_small`, `test_scmp_error_free_members`) are in `capi/scmp.zig`.

const std = @import("std");
const testing = std.testing;
const scmp = @import("scmp.zig");
const Ia = @import("../ia.zig").Ia;

const ScmpType = scmp.ScmpType;
const ScmpError = scmp.ScmpError;
const ScmpEcho = scmp.ScmpEcho;
const ScmpTraceroute = scmp.ScmpTraceroute;

const quoted = [_]u8{ 0xaa, 0xbb, 0xcc };

const ErrorCase = struct { err: ScmpError, bytes: []const u8 };

const error_cases = [_]ErrorCase{
    // Destination unreachable, port unreachable, with a quoted packet
    .{
        .err = .{ .kind = .destination_unreachable, .code = 4, .info = .none, .packet = &quoted },
        .bytes = &.{ 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xaa, 0xbb, 0xcc },
    },
    // Packet too big, MTU 1400
    .{
        .err = .{ .kind = .packet_too_big, .info = .{ .packet_too_big = .{ .mtu = 1400 } } },
        .bytes = &.{ 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x78 },
    },
    // Parameter problem, invalid hop field MAC, pointing to byte 258
    .{
        .err = .{ .kind = .parameter_problem, .code = 51, .info = .{ .parameter_problem = .{ .pointer = 258 } } },
        .bytes = &.{ 0x04, 0x33, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02 },
    },
    // External interface down, interface 42 of 1-ff00:0:111
    .{
        .err = .{ .kind = .external_interface_down, .info = .{ .external_interface_down = .{
            .ia = Ia.fromRaw(0x1ff0000000111),
            .interface = 42,
        } } },
        .bytes = &.{
            0x05, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00, 0x00, 0x00, 0x01, 0x11, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x2a,
        },
    },
    // Internal connectivity down, interface 1 to interface 2 of 1-ff00:0:111
    .{
        .err = .{ .kind = .internal_connectivity_down, .info = .{ .internal_connectivity_down = .{
            .ia = Ia.fromRaw(0x1ff0000000111),
            .ingress_interface = 1,
            .egress_interface = 2,
        } } },
        .bytes = &.{
            0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00, 0x00, 0x00, 0x01, 0x11, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        },
    },
};

fn expectErrorEql(expected: ScmpError, actual: ScmpError) !void {
    try testing.expectEqual(expected.kind, actual.kind);
    try testing.expectEqual(expected.code, actual.code);
    try testing.expectEqualDeep(expected.info, actual.info);
    try testing.expectEqualSlices(u8, expected.packet, actual.packet);
}

test "serialize_scmp_echo" {
    const data = [_]u8{ 0x18, 0x09, 0x58, 0x68, 0x86, 0x08, 0xb1, 0x10 };
    const echo: ScmpEcho = .{ .kind = @fromBackingInt(@intCast(128)), .id = 65534, .seqno = 1, .data = &data };
    var buf: [16]u8 = undefined;
    try echo.serialize(&buf);
    // Once the checksum is implemented, bytes 2 and 3 are 0x94, 0xf1.
    try testing.expectEqualSlices(
        u8,
        &.{ 0x80, 0x00, 0x00, 0x00, 0xff, 0xfe, 0x00, 0x01, 0x18, 0x09, 0x58, 0x68, 0x86, 0x08, 0xb1, 0x10 },
        &buf,
    );
}

test "serialize_scmp_echo_buffer_too_small" {
    const echo: ScmpEcho = .{ .kind = .echo_request, .id = 1, .seqno = 2, .data = &.{ 1, 2, 3, 4 } };
    var buf: [11]u8 = undefined;
    try testing.expectError(error.BufTooSmall, echo.serialize(&buf));
}

test "deserialize_scmp_echo" {
    const buf = [_]u8{ 0x80, 0x00, 0x00, 0x00, 0xff, 0xfe, 0x00, 0x01, 0x18, 0x09, 0x58 };
    const echo = try ScmpEcho.deserialize(&buf);
    try testing.expectEqual(ScmpType.echo_request, echo.kind);
    try testing.expectEqual(65534, echo.id);
    try testing.expectEqual(1, echo.seqno);
    try testing.expectEqualSlices(u8, buf[8..], echo.data);
}

test "deserialize_scmp_echo_reply_without_data" {
    const buf = [_]u8{ 0x81, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x09 };
    const echo = try ScmpEcho.deserialize(&buf);
    try testing.expectEqual(ScmpType.echo_reply, echo.kind);
    try testing.expectEqual(7, echo.id);
    try testing.expectEqual(9, echo.seqno);
    try testing.expectEqual(0, echo.data.len);
}

test "deserialize_scmp_echo_buffer_too_small" {
    const buf = [_]u8{ 0x80, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00 };
    try testing.expectError(error.BufTooSmall, ScmpEcho.deserialize(&buf));
}

test "deserialize_scmp_echo_invalid_type" {
    // Type 1 is "destination unreachable", not an echo message.
    const buf = [_]u8{ 0x01, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x09 };
    try testing.expectError(error.PacketFieldInvalid, ScmpEcho.deserialize(&buf));
}

test "deserialize_scmp_echo_invalid_code" {
    const buf = [_]u8{ 0x80, 0x01, 0x00, 0x00, 0x00, 0x07, 0x00, 0x09 };
    try testing.expectError(error.ScmpCodeInvalid, ScmpEcho.deserialize(&buf));
}

test "scmp_type_code_and_error" {
    // Destination unreachable (type 1), code 2.
    const e = [_]u8{ 0x01, 0x02 };
    try testing.expectEqual(ScmpType.destination_unreachable, scmp.getType(&e));
    try testing.expectEqual(2, scmp.getCode(&e));
    try testing.expect(scmp.isError(&e));

    // Echo request (type 128) is an informational message.
    const echo = [_]u8{ 0x80, 0x00 };
    try testing.expectEqual(ScmpType.echo_request, scmp.getType(&echo));
    try testing.expectEqual(0, scmp.getCode(&echo));
    try testing.expect(!scmp.isError(&echo));
}

test "scmp_type_and_code_of_short_buffer" {
    const buf = [_]u8{0x80};
    try testing.expectEqual(ScmpType.echo_request, scmp.getType(&buf));
    try testing.expectEqual(0, scmp.getCode(&buf));
    try testing.expectEqual(0, @backingInt(scmp.getType(buf[0..0])));
}

test "serialize_scmp_error" {
    for (error_cases) |c| {
        try testing.expectEqual(c.bytes.len, c.err.len());
        var buf: [64]u8 = undefined;
        try c.err.serialize(&buf);
        try testing.expectEqualSlices(u8, c.bytes, buf[0..c.bytes.len]);
    }
}

test "deserialize_scmp_error" {
    for (error_cases) |c| {
        try expectErrorEql(c.err, try ScmpError.deserialize(c.bytes));
    }
}

test "serialize_scmp_error_buffer_too_small" {
    for (error_cases) |c| {
        var buf: [64]u8 = undefined;
        try testing.expectError(error.BufTooSmall, c.err.serialize(buf[0 .. c.bytes.len - 1]));
    }
}

test "scmp_error_unknown_type" {
    var err: ScmpError = .{ .kind = @fromBackingInt(@intCast(3)) };
    var buf: [64]u8 = undefined;
    try testing.expectEqual(0, err.len());
    try testing.expectError(error.PacketFieldInvalid, err.serialize(&buf));

    // An informational message is not an error either.
    err.kind = .echo_request;
    try testing.expectEqual(0, err.len());
    try testing.expectError(error.PacketFieldInvalid, err.serialize(&buf));

    // 3 is unassigned, 128 is an informational message and 100 is reserved for private experimentation.
    for ([_]u8{ 0, 3, 100, 128 }) |t| {
        const msg = [_]u8{ t, 0, 0, 0, 0, 0, 0, 0 };
        try testing.expectError(error.PacketFieldInvalid, ScmpError.deserialize(&msg));
    }
}

test "deserialize_scmp_error_too_short" {
    // Shorter than the SCMP header.
    try testing.expectError(error.BufTooSmall, ScmpError.deserialize(error_cases[0].bytes[0..3]));

    // The type specific information is cut off.
    for (error_cases[1..]) |c| {
        try testing.expectError(error.BufTooSmall, ScmpError.deserialize(c.bytes[0 .. c.bytes.len - 1]));
    }
}

test "deserialize_scmp_error_does_not_validate_code" {
    // The code is not validated, so codes allocated in the future are still passed on.
    const msg = [_]u8{ 0x01, 0x63, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    const err = try ScmpError.deserialize(&msg);
    try testing.expectEqual(99, err.code);
    try testing.expectEqual(0, err.packet.len);
}

fn errorText(err: ScmpError, buf: []u8) ![]const u8 {
    var w: std.Io.Writer = .fixed(buf);
    try err.write(&w);
    return w.buffered();
}

test "scmp_error_str" {
    const ia = Ia.fromRaw(0x0001ff0000000111);
    const cases = [_]struct { err: ScmpError, text: []const u8 }{
        .{
            .err = .{ .kind = .destination_unreachable, .code = 4 },
            .text = "SCMP error: destination unreachable (port unreachable)",
        },
        .{
            .err = .{ .kind = .packet_too_big, .info = .{ .packet_too_big = .{ .mtu = 1280 } } },
            .text = "SCMP error: packet too big, MTU 1280",
        },
        .{
            .err = .{ .kind = .parameter_problem, .code = 51, .info = .{ .parameter_problem = .{ .pointer = 12 } } },
            .text = "SCMP error: parameter problem (invalid hop field MAC), pointer 12",
        },
        .{
            .err = .{ .kind = .external_interface_down, .info = .{ .external_interface_down = .{ .ia = ia, .interface = 3 } } },
            .text = "SCMP error: external interface down, 1-ff00:0:111 interface 3",
        },
        .{
            .err = .{ .kind = .internal_connectivity_down, .info = .{ .internal_connectivity_down = .{
                .ia = ia,
                .ingress_interface = 2,
                .egress_interface = 3,
            } } },
            .text = "SCMP error: internal connectivity down, 1-ff00:0:111 interfaces 2>3",
        },
        // An unknown type and an unknown code
        .{ .err = .{ .kind = @fromBackingInt(@intCast(3)), .code = 9 }, .text = "SCMP error: unknown (unknown)" },
    };
    for (cases) |c| {
        var buf: [scmp.SCMP_ERROR_STRLEN]u8 = undefined;
        const s = try errorText(c.err, &buf);
        try testing.expectEqualStrings(c.text, s);
        try testing.expect(s.len < scmp.SCMP_ERROR_STRLEN);
    }
}

test "scmp_type_str" {
    try testing.expectEqualStrings("destination unreachable", ScmpType.destination_unreachable.name());
    try testing.expectEqualStrings("internal connectivity down", ScmpType.internal_connectivity_down.name());
    try testing.expectEqualStrings("echo reply", ScmpType.echo_reply.name());
    try testing.expectEqualStrings("traceroute request", @as(ScmpType, @fromBackingInt(@intCast(130))).name());
    try testing.expectEqualStrings("unknown", @as(ScmpType, @fromBackingInt(@intCast(3))).name());
    try testing.expectEqualStrings("unknown", @as(ScmpType, @fromBackingInt(@intCast(255))).name());
}

test "scmp_code_str" {
    try testing.expectEqualStrings("port unreachable", ScmpType.destination_unreachable.codeStr(4));
    try testing.expectEqualStrings("path expired", ScmpType.parameter_problem.codeStr(52));
    try testing.expectEqualStrings("none", ScmpType.packet_too_big.codeStr(0));
    try testing.expectEqualStrings("none", ScmpType.echo_request.codeStr(0));
}

test "scmp_code_str_unknown" {
    try testing.expectEqualStrings("unknown", ScmpType.destination_unreachable.codeStr(7));
    try testing.expectEqualStrings("unknown", ScmpType.parameter_problem.codeStr(2));
    try testing.expectEqualStrings("unknown", ScmpType.packet_too_big.codeStr(1));
    try testing.expectEqualStrings("unknown", @as(ScmpType, @fromBackingInt(@intCast(3))).codeStr(0));
}

test "serialize_scmp_traceroute_request" {
    const t: ScmpTraceroute = .{ .kind = .traceroute_request, .id = 65534, .seqno = 1, .ia = Ia.fromRaw(0), .interface = 0 };
    var buf: [scmp.SCMP_TRACEROUTE_LEN]u8 = undefined;
    try t.serialize(&buf);
    const expected = [_]u8{
        0x82, 0x00, 0x00, 0x00, 0xff, 0xfe, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    try testing.expectEqualSlices(u8, &expected, &buf);
}

const reply_bytes = [24]u8{
    0x83, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x09, 0x00, 0x01, 0xff, 0x00, 0x00, 0x00, 0x01, 0x11, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a,
};

test "serialize_scmp_traceroute_reply" {
    const t: ScmpTraceroute = .{
        .kind = .traceroute_reply,
        .id = 7,
        .seqno = 9,
        .ia = Ia.fromRaw(0x0001ff0000000111),
        .interface = 42,
    };
    var buf: [scmp.SCMP_TRACEROUTE_LEN]u8 = undefined;
    try t.serialize(&buf);
    try testing.expectEqualSlices(u8, &reply_bytes, &buf);
}

test "serialize_scmp_traceroute_buffer_too_small" {
    const t: ScmpTraceroute = .{ .kind = .traceroute_request, .id = 1, .seqno = 2, .ia = Ia.fromRaw(0), .interface = 0 };
    var buf: [scmp.SCMP_TRACEROUTE_LEN - 1]u8 = undefined;
    try testing.expectError(error.BufTooSmall, t.serialize(&buf));
}

test "deserialize_scmp_traceroute" {
    const t = try ScmpTraceroute.deserialize(&reply_bytes);
    try testing.expectEqual(ScmpType.traceroute_reply, t.kind);
    try testing.expectEqual(7, t.id);
    try testing.expectEqual(9, t.seqno);
    try testing.expectEqual(0x0001ff0000000111, t.ia.raw());
    try testing.expectEqual(42, t.interface);
}

test "deserialize_scmp_traceroute_round_trip" {
    const in: ScmpTraceroute = .{ .kind = .traceroute_request, .id = 0xabcd, .seqno = 0x1234, .ia = Ia.fromRaw(0), .interface = 0 };
    var buf: [scmp.SCMP_TRACEROUTE_LEN]u8 = undefined;
    try in.serialize(&buf);
    const out = try ScmpTraceroute.deserialize(&buf);
    try testing.expectEqualDeep(in, out);
}

test "deserialize_scmp_traceroute_buffer_too_small" {
    var buf: [scmp.SCMP_TRACEROUTE_LEN - 1]u8 = @splat(0);
    buf[0] = 0x82;
    try testing.expectError(error.BufTooSmall, ScmpTraceroute.deserialize(&buf));
}

test "deserialize_scmp_traceroute_invalid_type" {
    // Type 128 is an echo request, not a traceroute message.
    var buf: [scmp.SCMP_TRACEROUTE_LEN]u8 = @splat(0);
    buf[0] = 0x80;
    try testing.expectError(error.PacketFieldInvalid, ScmpTraceroute.deserialize(&buf));
}

test "deserialize_scmp_traceroute_invalid_code" {
    var buf: [scmp.SCMP_TRACEROUTE_LEN]u8 = @splat(0);
    buf[0] = 0x82;
    buf[1] = 0x01;
    try testing.expectError(error.ScmpCodeInvalid, ScmpTraceroute.deserialize(&buf));
}
