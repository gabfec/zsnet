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

//! The UDP header (csnet: lib/data_plane/udp.c).

const std = @import("std");
const Error = @import("../error.zig").Error;

/// The size of the UDP header.
pub const UDP_HDR_LEN = 8;

/// The header of a UDP datagram. `data` is not owned: deserializing points it into the buffer (it may be shorter than
/// `data_length` if the data continues in another buffer); serializing only uses `data_length`, the data is sent from
/// where it is.
pub const Udp = struct {
    src_port: u16,
    dst_port: u16,
    data_length: u16 = 0,
    data: []const u8 = &.{},

    /// The length of the datagram, header and data.
    pub fn len(self: Udp) usize {
        return UDP_HDR_LEN + @as(usize, self.data_length);
    }

    /// Writes the header (not the data) into `buf`; returns `UDP_HDR_LEN`. `error.BufTooSmall`. The checksum is 0:
    /// the socket sets it.
    pub fn serialize(self: Udp, buf: []u8) Error!usize {
        if (UDP_HDR_LEN + @as(usize, self.data_length) > std.math.maxInt(u16)) return error.MsgTooLarge;
        if (buf.len < UDP_HDR_LEN) return error.BufTooSmall;

        std.mem.writeInt(u16, buf[0..2], self.src_port, .big);
        std.mem.writeInt(u16, buf[2..4], self.dst_port, .big);
        std.mem.writeInt(u16, buf[4..6], @intCast(self.len()), .big);
        // The socket sets the checksum, which covers the SCION header and the data
        std.mem.writeInt(u16, buf[6..8], 0, .big);
        return UDP_HDR_LEN;
    }

    /// Reads the header. `error.NotEnoughData` if the buffer is shorter than the header, `error.PacketFieldInvalid`
    /// if the length field is shorter than the header. `data_length` comes from the length field; `data` is the part
    /// of the data that is in the buffer, bytes after it are ignored.
    pub fn deserialize(buf: []const u8) Error!Udp {
        if (buf.len < UDP_HDR_LEN) return error.NotEnoughData;
        const src_port = std.mem.readInt(u16, buf[0..2], .big);
        const dst_port = std.mem.readInt(u16, buf[2..4], .big);
        const udp_len: usize = std.mem.readInt(u16, buf[4..6], .big);

        // The declared length is shorter than the header itself
        if (udp_len < UDP_HDR_LEN) return error.PacketFieldInvalid;
        const data_length = udp_len - UDP_HDR_LEN;
        const in_buf = @min(data_length, buf.len - UDP_HDR_LEN);
        return .{ .src_port = src_port, .dst_port = dst_port, .data_length = @intCast(data_length), .data = buf[UDP_HDR_LEN..][0..in_buf] };
    }
};

const header = [8]u8{ 0x7a, 0x69, 0x79, 0x18, 0x00, 0x08, 0x00, 0x00 };
const with_data = [13]u8{ 0x7a, 0x69, 0x79, 0x18, 0x00, 0x0d, 0x00, 0x00, 'h', 'e', 'l', 'l', 'o' };

test "serialize_udp" {
    const udp: Udp = .{ .src_port = 31337, .dst_port = 31000 };
    var buf: [8]u8 = undefined;
    try std.testing.expectEqual(8, try udp.serialize(&buf));
    try std.testing.expectEqualSlices(u8, &header, &buf);
}

test "deserialize_udp" {
    const udp = try Udp.deserialize(&header);
    try std.testing.expectEqual(31337, udp.src_port);
    try std.testing.expectEqual(31000, udp.dst_port);
    try std.testing.expectEqual(0, udp.data.len);
}

test "serialize_udp_with_data" {
    const udp: Udp = .{ .src_port = 31337, .dst_port = 31000, .data_length = 5 };
    var buf: [13]u8 = @splat(0);
    // Only the header is serialized, its length includes the data
    try std.testing.expectEqual(UDP_HDR_LEN, try udp.serialize(&buf));
    try std.testing.expectEqualSlices(u8, &(with_data[0..8].* ++ [5]u8{ 0, 0, 0, 0, 0 }), &buf);
}

test "serialize_udp_buffer_too_small" {
    const udp: Udp = .{ .src_port = 1, .dst_port = 2, .data_length = 5 };
    var buf: [UDP_HDR_LEN - 1]u8 = undefined;
    try std.testing.expectError(error.BufTooSmall, udp.serialize(&buf));
}

test "serialize_udp_message_too_large" {
    // The 8 byte header plus the payload no longer fits the 16 bit length field.
    const udp: Udp = .{ .src_port = 1, .dst_port = 2, .data_length = std.math.maxInt(u16) - 7 };
    var buf: [8]u8 = undefined;
    try std.testing.expectError(error.MsgTooLarge, udp.serialize(&buf));
}

test "deserialize_udp_with_data" {
    const udp = try Udp.deserialize(&with_data);
    try std.testing.expectEqual(31337, udp.src_port);
    try std.testing.expectEqual(31000, udp.dst_port);
    try std.testing.expectEqual(5, udp.data_length);
    try std.testing.expectEqualStrings("hello", udp.data);
    // The data is in the buffer, it is not copied
    try std.testing.expectEqual(@as([*]const u8, &with_data) + UDP_HDR_LEN, udp.data.ptr);
}

test "deserialize_udp_ignores_trailing_bytes" {
    // The payload length comes from the UDP length field, not from the size of the buffer.
    const buf = [_]u8{ 0x00, 0x01, 0x00, 0x02, 0x00, 0x0a, 0x00, 0x00, 'a', 'b', 'c', 'd' };
    const udp = try Udp.deserialize(&buf);
    try std.testing.expectEqual(2, udp.data_length);
    try std.testing.expectEqualStrings("ab", udp.data);
}

test "deserialize_udp_incomplete_header" {
    try std.testing.expectError(error.NotEnoughData, Udp.deserialize(header[0..7]));
}

test "deserialize_udp_length_shorter_than_header" {
    const buf = [_]u8{ 0x7a, 0x69, 0x79, 0x18, 0x00, 0x04, 0x00, 0x00 };
    try std.testing.expectError(error.PacketFieldInvalid, Udp.deserialize(&buf));
}

// The data can continue in another buffer, so only the header needs to be in this one.
test "deserialize_udp_without_data" {
    const udp = try Udp.deserialize(with_data[0..8]);
    try std.testing.expectEqual(5, udp.data_length);
    try std.testing.expectEqual(@as([*]const u8, &with_data) + UDP_HDR_LEN, udp.data.ptr);
}
