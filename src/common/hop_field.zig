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

//! Hop fields of SCION path headers (csnet: lib/common/hop_field.c).

const std = @import("std");

/// The size of a serialized hop field.
pub const HOP_LEN = 12;
pub const MAC_LEN = 6;
/// The flags in the first byte of a hop field.
pub const FLAG_EGRESS_ROUTER_ALERT: u8 = 0x1;
pub const FLAG_INGRESS_ROUTER_ALERT: u8 = 0x2;

pub const HopField = struct {
    egress_router_alert: bool = false,
    ingress_router_alert: bool = false,
    exp_time: u8 = 0,
    cons_ingress: u16 = 0,
    cons_egress: u16 = 0,
    mac: [MAC_LEN]u8 = @splat(0),

    /// Writes the first `HOP_LEN` bytes of `buf` (asserts the length).
    pub fn serialize(self: HopField, buf: []u8) void {
        std.debug.assert(buf.len >= HOP_LEN);
        buf[0] = (if (self.egress_router_alert) FLAG_EGRESS_ROUTER_ALERT else 0) | (if (self.ingress_router_alert) FLAG_INGRESS_ROUTER_ALERT else 0);
        buf[1] = self.exp_time;
        std.mem.writeInt(u16, buf[2..4], self.cons_ingress, .big);
        std.mem.writeInt(u16, buf[4..6], self.cons_egress, .big);
        @memcpy(buf[6..][0..MAC_LEN], &self.mac);
    }

    /// Reads the first `HOP_LEN` bytes of `buf` (asserts the length).
    pub fn deserialize(buf: []const u8) HopField {
        std.debug.assert(buf.len >= HOP_LEN);
        return .{
            .egress_router_alert = buf[0] & FLAG_EGRESS_ROUTER_ALERT != 0,
            .ingress_router_alert = buf[0] & FLAG_INGRESS_ROUTER_ALERT != 0,
            .exp_time = buf[1],
            .cons_ingress = std.mem.readInt(u16, buf[2..4], .big),
            .cons_egress = std.mem.readInt(u16, buf[4..6], .big),
            .mac = buf[6..][0..MAC_LEN].*,
        };
    }
};

const test_buf = [HOP_LEN]u8{ 0x00, 0x3f, 0x01, 0x2d, 0x00, 0x00, 0x60, 0xe4, 0xba, 0xd9, 0xf1, 0xbe };

test "serialize_hop_field" {
    const hop: HopField = .{
        .exp_time = 63,
        .cons_ingress = 301,
        .cons_egress = 0,
        .mac = .{ 0x60, 0xe4, 0xba, 0xd9, 0xf1, 0xbe },
    };
    var buf: [HOP_LEN]u8 = undefined;
    hop.serialize(&buf);
    try std.testing.expectEqualSlices(u8, &test_buf, &buf);
}

test "deserialize_hop_field" {
    const hop = HopField.deserialize(&test_buf);
    try std.testing.expect(!hop.ingress_router_alert);
    try std.testing.expect(!hop.egress_router_alert);
    try std.testing.expectEqual(@as(u8, 63), hop.exp_time);
    try std.testing.expectEqual(@as(u16, 301), hop.cons_ingress);
    try std.testing.expectEqual(@as(u16, 0), hop.cons_egress);
    try std.testing.expectEqualSlices(u8, test_buf[6..], &hop.mac);
}

test "hop_field_router_alerts" {
    const cases = [_]struct { ingress: bool, egress: bool, flags: u8 }{
        .{ .ingress = false, .egress = false, .flags = 0x00 },
        .{ .ingress = false, .egress = true, .flags = 0x01 },
        .{ .ingress = true, .egress = false, .flags = 0x02 },
        .{ .ingress = true, .egress = true, .flags = 0x03 },
    };
    for (cases) |c| {
        const hop: HopField = .{ .ingress_router_alert = c.ingress, .egress_router_alert = c.egress };
        var buf: [HOP_LEN]u8 = undefined;
        hop.serialize(&buf);
        try std.testing.expectEqual(c.flags, buf[0]);
        const parsed = HopField.deserialize(&buf);
        try std.testing.expectEqual(c.ingress, parsed.ingress_router_alert);
        try std.testing.expectEqual(c.egress, parsed.egress_router_alert);
    }
}

test "hop_field_round_trip_extremes" {
    const hop: HopField = .{ .exp_time = 255, .cons_ingress = 65535, .cons_egress = 65535, .mac = @splat(0xff) };
    var buf: [HOP_LEN]u8 = undefined;
    hop.serialize(&buf);
    const parsed = HopField.deserialize(&buf);
    try std.testing.expectEqual(@as(u8, 255), parsed.exp_time);
    try std.testing.expectEqual(@as(u16, 65535), parsed.cons_ingress);
    try std.testing.expectEqual(@as(u16, 65535), parsed.cons_egress);
    try std.testing.expectEqualSlices(u8, &hop.mac, &parsed.mac);
}
