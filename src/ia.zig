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

//! ISD-AS identifiers (csnet: lib/common/isd_as.c).

const std = @import("std");
const Error = @import("error.zig").Error;

pub const ISD_BITS = 16;
pub const AS_BITS = 48;
pub const MAX_AS: u64 = (1 << AS_BITS) - 1;
pub const IA_BYTES = 8;
/// The size of a buffer for the text of any IA, including the terminating NUL (`SCION_IA_STRLEN`).
pub const IA_STRLEN = 21;

/// An ISD-AS: the ISD in the upper 16 bits, the AS in the lower 48 bits (`scion_ia`).
pub const Ia = enum(u64) {
    _,

    pub fn new(isd_num: u16, as_num: u64) Ia {
        return @enumFromInt((@as(u64, isd_num) << AS_BITS) | (as_num & MAX_AS));
    }

    pub fn fromRaw(v: u64) Ia {
        return @enumFromInt(v);
    }

    pub fn raw(self: Ia) u64 {
        return @intFromEnum(self);
    }

    pub fn isd(self: Ia) u16 {
        return @intCast(self.raw() >> AS_BITS);
    }

    pub fn asn(self: Ia) u64 {
        return self.raw() & MAX_AS;
    }

    /// The IA with the AS number 0.
    pub fn toWildcard(self: Ia) Ia {
        return new(self.isd(), 0);
    }

    pub fn isWildcard(self: Ia) bool {
        return self.isd() == 0 or self.asn() == 0;
    }

    /// Parses "<isd>-<as>", the AS as a decimal number or as three groups of hex digits ("ff00:0:110").
    /// `error.InvalidIsdAsStr` if the text is not an IA.
    pub fn parse(s: []const u8) Error!Ia {
        const dash = std.mem.indexOfScalar(u8, s, '-') orelse return error.InvalidIsdAsStr;
        const isd_num = try parseNumber(u16, s[0..dash], 10);
        const as_str = s[dash + 1 ..];
        if (std.mem.indexOfScalar(u8, as_str, ':') == null) {
            return new(isd_num, try parseNumber(u64, as_str, 10));
        }
        var groups = std.mem.splitScalar(u8, as_str, ':');
        var as_num: u64 = 0;
        for (0..3) |_| {
            const group = groups.next() orelse return error.InvalidIsdAsStr;
            if (group.len > 4) return error.InvalidIsdAsStr;
            as_num = (as_num << 16) | try parseNumber(u16, group, 16);
        }
        if (groups.next() != null) return error.InvalidIsdAsStr;
        return new(isd_num, as_num);
    }

    /// Formats like `scion_ia_str` ("2-ff00:0:222", "1-17" for an AS number below 2^32).
    pub fn format(self: Ia, w: *std.Io.Writer) std.Io.Writer.Error!void {
        const a = self.asn();
        const first = (a >> 32) & 0xffff;
        if (first == 0) {
            try w.print("{d}-{d}", .{ self.isd(), @as(u32, @truncate(a)) });
        } else {
            try w.print("{d}-{x}:{x}:{x}", .{ self.isd(), first, (a >> 16) & 0xffff, a & 0xffff });
        }
    }

    /// The text of the IA in `buf` (at most `IA_STRLEN - 1` characters), without a terminating NUL.
    pub fn str(self: Ia, buf: *[IA_STRLEN]u8) []u8 {
        var w: std.Io.Writer = .fixed(buf);
        self.format(&w) catch unreachable;
        return w.buffered();
    }
};

/// Parses a non-empty run of digits of the base without sign or overflow.
fn parseNumber(comptime T: type, s: []const u8, base: u8) Error!T {
    if (s.len == 0) return error.InvalidIsdAsStr;
    var v: T = 0;
    for (s) |c| {
        const d: u8 = switch (c) {
            '0'...'9' => c - '0',
            'a'...'f' => c - 'a' + 10,
            'A'...'F' => c - 'A' + 10,
            else => return error.InvalidIsdAsStr,
        };
        if (d >= base) return error.InvalidIsdAsStr;
        v = std.math.mul(T, v, base) catch return error.InvalidIsdAsStr;
        v = std.math.add(T, v, d) catch return error.InvalidIsdAsStr;
    }
    return v;
}

test "ia_from_isd_as" {
    try std.testing.expectEqual(Ia.fromRaw(0x2ff0000000222), Ia.new(0x2, 0xff0000000222));
}

test "ia_from_isd_as_too_large_as" {
    try std.testing.expectEqual(Ia.fromRaw(0x2ff0000000222), Ia.new(0x2, 0x55ff0000000222));
}

test "get_isd" {
    try std.testing.expectEqual(@as(u16, 0x2), Ia.fromRaw(0x2ff0000000222).isd());
}

test "get_as" {
    try std.testing.expectEqual(@as(u64, 0xff0000000222), Ia.fromRaw(0x2ff0000000222).asn());
}

test "to_wildcard" {
    const wc = Ia.fromRaw(0x2ff0000000222).toWildcard();
    try std.testing.expectEqual(@as(u64, 0), wc.asn());
    try std.testing.expectEqual(@as(u16, 2), wc.isd());
}

test "is_wildcard" {
    const ia = Ia.fromRaw(0x2ff0000000222);
    try std.testing.expect(!ia.isWildcard());
    try std.testing.expect(ia.toWildcard().isWildcard());
    try std.testing.expect(Ia.fromRaw(0x2000000000000).isWildcard());
    try std.testing.expect(Ia.fromRaw(0x0ff0000000222).isWildcard());
    try std.testing.expect(Ia.fromRaw(0).isWildcard());
}

test "parse_ia" {
    try std.testing.expectEqual(Ia.fromRaw(0x2ff0000000222), try Ia.parse("2-ff00:0:222"));
    try std.testing.expectEqual(Ia.fromRaw(0x47000000000058), try Ia.parse("71-88"));
    try std.testing.expectEqual(Ia.fromRaw(0x40000000030072), try Ia.parse("64-196722"));
}

test "parse_invalid" {
    const invalid = [_][]const u8{ "", "2", "-1", "2-", "x-1", "65536-1", "1-ff00:0", "1-ff00:0:1:2", "1-g:0:0", "1--1", "1-ff00::1" };
    for (invalid) |s| {
        try std.testing.expectError(error.InvalidIsdAsStr, Ia.parse(s));
    }
}

test "str" {
    var buf: [IA_STRLEN]u8 = undefined;
    try std.testing.expectEqualStrings("2-ff00:0:222", Ia.fromRaw(0x2ff0000000222).str(&buf));
    try std.testing.expectEqualStrings("71-88", Ia.fromRaw(0x47000000000058).str(&buf));
    try std.testing.expectEqualStrings("64-196722", Ia.fromRaw(0x40000000030072).str(&buf));
    try std.testing.expect(Ia.fromRaw(std.math.maxInt(u64)).str(&buf).len < IA_STRLEN);
}
