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

//! Info fields of SCION path headers (csnet: lib/common/info_field.c).

const std = @import("std");

/// The size of a serialized info field.
pub const INFO_LEN = 8;
/// The flags in the first byte of an info field.
pub const FLAG_CONS_DIR: u8 = 0x1;
pub const FLAG_PEER: u8 = 0x2;

pub const InfoField = struct {
    cons_dir: bool = false,
    peer: bool = false,
    seg_id: u16 = 0,
    timestamp: u32 = 0,

    /// Writes the first `INFO_LEN` bytes of `buf` (asserts the length).
    pub fn serialize(self: InfoField, buf: []u8) void {
        std.debug.assert(buf.len >= INFO_LEN);
        buf[0] = (if (self.cons_dir) FLAG_CONS_DIR else 0) | (if (self.peer) FLAG_PEER else 0);
        buf[1] = 0; // reserved
        std.mem.writeInt(u16, buf[2..4], self.seg_id, .big);
        std.mem.writeInt(u32, buf[4..8], self.timestamp, .big);
    }

    /// Reads the first `INFO_LEN` bytes of `buf` (asserts the length).
    pub fn deserialize(buf: []const u8) InfoField {
        std.debug.assert(buf.len >= INFO_LEN);
        return .{
            .cons_dir = buf[0] & FLAG_CONS_DIR != 0,
            .peer = buf[0] & FLAG_PEER != 0,
            .seg_id = std.mem.readInt(u16, buf[2..4], .big),
            .timestamp = std.mem.readInt(u32, buf[4..8], .big),
        };
    }
};

const test_buf = [INFO_LEN]u8{ 0x01, 0x00, 0x3b, 0xfa, 0x67, 0x36, 0x0e, 0xff };

test "serialize_info_field" {
    const info: InfoField = .{ .peer = false, .cons_dir = true, .seg_id = 0x3bfa, .timestamp = 1731596031 };
    var buf: [INFO_LEN]u8 = undefined;
    info.serialize(&buf);
    try std.testing.expectEqualSlices(u8, &test_buf, &buf);
}

test "deserialize_info_field" {
    const info = InfoField.deserialize(&test_buf);
    try std.testing.expect(!info.peer);
    try std.testing.expect(info.cons_dir);
    try std.testing.expectEqual(@as(u16, 0x3bfa), info.seg_id);
    try std.testing.expectEqual(@as(u32, 1731596031), info.timestamp);
}

test "info_field_flags" {
    const cases = [_]struct { peer: bool, cons_dir: bool, flags: u8 }{
        .{ .peer = false, .cons_dir = false, .flags = 0x00 },
        .{ .peer = false, .cons_dir = true, .flags = 0x01 },
        .{ .peer = true, .cons_dir = false, .flags = 0x02 },
        .{ .peer = true, .cons_dir = true, .flags = 0x03 },
    };
    for (cases) |c| {
        const info: InfoField = .{ .peer = c.peer, .cons_dir = c.cons_dir };
        var buf: [INFO_LEN]u8 = undefined;
        info.serialize(&buf);
        try std.testing.expectEqual(c.flags, buf[0]);
        const parsed = InfoField.deserialize(&buf);
        try std.testing.expectEqual(c.peer, parsed.peer);
        try std.testing.expectEqual(c.cons_dir, parsed.cons_dir);
    }
}

test "info_field_round_trip_extremes" {
    const info: InfoField = .{ .peer = true, .cons_dir = true, .seg_id = 65535, .timestamp = std.math.maxInt(u32) };
    var buf: [INFO_LEN]u8 = undefined;
    info.serialize(&buf);
    const parsed = InfoField.deserialize(&buf);
    try std.testing.expectEqual(@as(u16, 65535), parsed.seg_id);
    try std.testing.expectEqual(@as(u32, std.math.maxInt(u32)), parsed.timestamp);
}

test "deserialize_info_field_ignores_reserved_bits" {
    const buf = [_]u8{ 0xfc, 0xff, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02 };
    const parsed = InfoField.deserialize(&buf);
    try std.testing.expect(!parsed.peer);
    try std.testing.expect(!parsed.cons_dir);
    try std.testing.expectEqual(@as(u16, 1), parsed.seg_id);
    try std.testing.expectEqual(@as(u32, 2), parsed.timestamp);
}
