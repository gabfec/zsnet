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

//! Address families and host addresses (csnet: lib/util/addr.c).

const std = @import("std");
const sys = @import("sys.zig");
const Error = @import("error.zig").Error;
const Ia = @import("ia.zig").Ia;

/// The address families of SCION sockets (`enum scion_addr_family`; the raw values are the ones of the platform).
pub const AddrFamily = enum {
    inet,
    inet6,

    pub fn toRaw(self: AddrFamily) c_int {
        return switch (self) {
            .inet => sys.AF_INET,
            .inet6 => sys.AF_INET6,
        };
    }

    /// `error.AddrFamilyUnknown` for any other value.
    pub fn fromRaw(raw: c_int) Error!AddrFamily {
        if (raw == sys.AF_INET) return .inet;
        if (raw == sys.AF_INET6) return .inet6;
        return error.AddrFamilyUnknown;
    }

    pub fn of(ip: Ip) AddrFamily {
        return switch (ip) {
            .v4 => .inet,
            .v6 => .inet6,
        };
    }

    /// The wildcard address of the family (0.0.0.0 or ::).
    pub fn unspecified(self: AddrFamily) Ip {
        return switch (self) {
            .inet => .{ .v4 = .{ 0, 0, 0, 0 } },
            .inet6 => .{ .v6 = @splat(0) },
        };
    }
};

/// An IP address in network byte order.
pub const Ip = union(enum) {
    v4: [4]u8,
    v6: [16]u8,

    /// Parses dotted IPv4 or RFC 4291 IPv6 text ("::1", "fd00:f00d:cafe::7f00:55", "::ffff:1.2.3.4"), null if invalid.
    pub fn parse(s: []const u8) ?Ip {
        if (std.mem.indexOfScalar(u8, s, ':') != null) {
            return if (parseV6(s)) |a| .{ .v6 = a } else null;
        }
        return if (parseV4(s)) |a| .{ .v4 = a } else null;
    }

    pub fn eql(a: Ip, b: Ip) bool {
        return std.meta.eql(a, b);
    }

    /// Formats like inet_ntop (IPv6 with the longest run of zero groups compressed).
    pub fn format(self: Ip, w: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (self) {
            .v4 => |a| try w.print("{d}.{d}.{d}.{d}", .{ a[0], a[1], a[2], a[3] }),
            .v6 => |a| try formatV6(a, w),
        }
    }
};

/// Dotted decimal: four numbers of at most three digits, 0 to 255, without leading zeros.
fn parseV4(s: []const u8) ?[4]u8 {
    var out: [4]u8 = undefined;
    var parts = std.mem.splitScalar(u8, s, '.');
    for (&out) |*o| {
        const part = parts.next() orelse return null;
        if (part.len == 0 or part.len > 3) return null;
        if (part.len > 1 and part[0] == '0') return null;
        var v: u16 = 0;
        for (part) |c| {
            if (c < '0' or c > '9') return null;
            v = v * 10 + (c - '0');
        }
        if (v > 255) return null;
        o.* = @intCast(v);
    }
    if (parts.next() != null) return null;
    return out;
}

fn hexDigit(c: u8) ?u4 {
    return switch (c) {
        '0'...'9' => @intCast(c - '0'),
        'a'...'f' => @intCast(c - 'a' + 10),
        'A'...'F' => @intCast(c - 'A' + 10),
        else => null,
    };
}

/// RFC 4291 text: groups of 1 to 4 hex digits, one "::" for the longest run of zero groups, a dotted IPv4 address
/// as the last two groups.
fn parseV6(s: []const u8) ?[16]u8 {
    var groups: [8]u16 = @splat(0);
    var n: usize = 0;
    var gap: ?usize = null;
    var i: usize = 0;
    if (std.mem.startsWith(u8, s, "::")) {
        gap = 0;
        i = 2;
    } else if (s.len > 0 and s[0] == ':') {
        return null;
    }
    while (i < s.len) {
        // A group, or the IPv4 address at the end
        const start = i;
        var v: u16 = 0;
        while (i < s.len and hexDigit(s[i]) != null) : (i += 1) {
            if (i - start >= 4) return null;
            v = (v << 4) | hexDigit(s[i]).?;
        }
        if (i < s.len and s[i] == '.') {
            const v4 = parseV4(s[start..]) orelse return null;
            if (n + 2 > 8) return null;
            groups[n] = (@as(u16, v4[0]) << 8) | v4[1];
            groups[n + 1] = (@as(u16, v4[2]) << 8) | v4[3];
            n += 2;
            i = s.len;
            break;
        }
        if (i == start or n >= 8) return null;
        groups[n] = v;
        n += 1;
        if (i == s.len) break;
        if (s[i] != ':') return null;
        i += 1;
        if (i == s.len) return null; // a single colon at the end
        if (s[i] == ':') {
            if (gap != null) return null;
            gap = n;
            i += 1;
        }
    }
    if (gap) |g| {
        if (n > 7) return null;
        // The groups after the gap move to the end
        const tail = n - g;
        var k: usize = 0;
        while (k < tail) : (k += 1) groups[7 - k] = groups[n - 1 - k];
        for (groups[g .. 8 - tail]) |*z| z.* = 0;
    } else if (n != 8) {
        return null;
    }
    var out: [16]u8 = undefined;
    for (groups, 0..) |g, k| std.mem.writeInt(u16, out[2 * k ..][0..2], g, .big);
    return out;
}

fn formatV6(a: [16]u8, w: *std.Io.Writer) std.Io.Writer.Error!void {
    var groups: [8]u16 = undefined;
    for (&groups, 0..) |*g, k| g.* = std.mem.readInt(u16, a[2 * k ..][0..2], .big);

    // ::ffff:1.2.3.4
    if (std.mem.allEqual(u16, groups[0..5], 0) and groups[5] == 0xffff) {
        return w.print("::ffff:{d}.{d}.{d}.{d}", .{ a[12], a[13], a[14], a[15] });
    }

    // The first longest run of at least two zero groups is written as "::"
    var best_start: usize = 0;
    var best_len: usize = 0;
    var k: usize = 0;
    while (k < 8) {
        if (groups[k] != 0) {
            k += 1;
            continue;
        }
        const start = k;
        while (k < 8 and groups[k] == 0) k += 1;
        if (k - start > best_len) {
            best_start = start;
            best_len = k - start;
        }
    }
    if (best_len < 2) best_len = 0;

    k = 0;
    while (k < 8) {
        if (best_len > 0 and k == best_start) {
            try w.writeAll("::");
            k += best_len;
            continue;
        }
        if (k > 0 and !(best_len > 0 and k == best_start + best_len)) try w.writeByte(':');
        try w.print("{x}", .{groups[k]});
        k += 1;
    }
}

/// A host address with a port (the IP address of a `struct sockaddr_in` or `sockaddr_in6`).
pub const SocketAddr = struct {
    ip: Ip,
    port: u16,
    /// IPv6 only
    flowinfo: u32 = 0,
    /// IPv6 only
    scope_id: u32 = 0,

    pub fn eql(a: SocketAddr, b: SocketAddr) bool {
        return a.port == b.port and a.ip.eql(b.ip) and a.flowinfo == b.flowinfo and a.scope_id == b.scope_id;
    }

    /// "1.2.3.4:80" or "[::1]:80"
    pub fn format(self: SocketAddr, w: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (self.ip) {
            .v4 => try w.print("{f}:{d}", .{ self.ip, self.port }),
            .v6 => try w.print("[{f}]:{d}", .{ self.ip, self.port }),
        }
    }
};

pub const ParsedAddr = struct { ia: Ia, addr: SocketAddr };

/// Parses a SCION address "<ISD-AS>,<IP>" (`scion_addr_parse`). `error.AddrInvalid` if invalid.
pub fn parse(s: []const u8, port: u16) Error!ParsedAddr {
    const comma = std.mem.indexOfScalar(u8, s, ',') orelse return error.AddrInvalid;
    const ia = Ia.parse(s[0..comma]) catch return error.AddrInvalid;
    const ip = Ip.parse(s[comma + 1 ..]) orelse return error.AddrInvalid;
    return .{ .ia = ia, .addr = .{ .ip = ip, .port = port } };
}

/// Creates an address from the text of an IP address of the family, the wildcard address for null (`scion_addr_from_ip`).
/// `error.AddrInvalid` if the text is not an address of the family.
pub fn fromIp(family: AddrFamily, ip: ?[]const u8, port: u16) Error!SocketAddr {
    const addr_ip: Ip = if (ip) |text| blk: {
        const parsed = Ip.parse(text) orelse return error.AddrInvalid;
        if (AddrFamily.of(parsed) != family) return error.AddrInvalid;
        break :blk parsed;
    } else family.unspecified();
    return .{ .ip = addr_ip, .port = port };
}

/// Writes "<IA>,<IP>:<port>" like `scion_addr_print` (IPv6 without brackets, as csnet does: see the C source).
pub fn write(w: *std.Io.Writer, addr: SocketAddr, ia: Ia) std.Io.Writer.Error!void {
    try w.print("{f},{f}:{d}", .{ ia, addr.ip, addr.port });
}

fn expectFormat(expected: []const u8, value: anytype) !void {
    var buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try w.print("{f}", .{value});
    try std.testing.expectEqualStrings(expected, w.buffered());
}

test "parse_ipv4" {
    const r = try parse("1-ff00:0:133,127.0.0.100", 30041);
    try std.testing.expectEqual(try Ia.parse("1-ff00:0:133"), r.ia);
    try std.testing.expectEqual(@as(u16, 30041), r.addr.port);
    try std.testing.expect(r.addr.ip.eql(.{ .v4 = .{ 127, 0, 0, 100 } }));
}

test "parse_ipv6" {
    const r = try parse("2-ff00:0:222,fd00:f00d:cafe::7f00:55", 1234);
    try std.testing.expectEqual(@as(u16, 1234), r.addr.port);
    const expected: [16]u8 = .{ 0xfd, 0x00, 0xf0, 0x0d, 0xca, 0xfe, 0, 0, 0, 0, 0, 0, 0x7f, 0x00, 0x00, 0x55 };
    try std.testing.expect(r.addr.ip.eql(.{ .v6 = expected }));
}

test "parse_invalid" {
    const invalid = [_][]const u8{
        "",
        "1-ff00:0:133",
        "1-ff00:0:133,",
        ",127.0.0.1",
        "1-ff00:0:133,not-an-ip",
        "not-an-ia,127.0.0.1",
        "1-ff00:0:133,127.0.0.256",
    };
    for (invalid) |s| try std.testing.expectError(error.AddrInvalid, parse(s, 1));
}

test "from_ip" {
    const a = try fromIp(.inet, "10.1.2.3", 80);
    try std.testing.expect(a.ip.eql(.{ .v4 = .{ 10, 1, 2, 3 } }));
    try std.testing.expectEqual(@as(u16, 80), a.port);
    const b = try fromIp(.inet6, "fd00::2", 81);
    try std.testing.expect(b.ip.eql(.{ .v6 = .{ 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 } }));
    try std.testing.expectEqual(@as(u16, 81), b.port);
}

test "from_ip_wildcard" {
    const a = try fromIp(.inet, null, 0);
    try std.testing.expect(a.ip.eql(.{ .v4 = .{ 0, 0, 0, 0 } }));
    try std.testing.expectEqual(@as(u16, 0), a.port);
    const b = try fromIp(.inet6, null, 30041);
    try std.testing.expect(b.ip.eql(.{ .v6 = @splat(0) }));
    try std.testing.expectEqual(@as(u16, 30041), b.port);
}

test "from_ip_invalid" {
    try std.testing.expectError(error.AddrInvalid, fromIp(.inet, "fd00::2", 1));
    try std.testing.expectError(error.AddrInvalid, fromIp(.inet6, "10.1.2.3", 1));
    try std.testing.expectError(error.AddrInvalid, fromIp(.inet, "garbage", 1));
    try std.testing.expectError(error.AddrFamilyUnknown, AddrFamily.fromRaw(12345));
}

test "ip text round trip" {
    const texts = [_][]const u8{ "0.0.0.0", "127.0.0.1", "255.255.255.255", "::", "::1", "1::", "fd00:f00d:cafe::7f00:55", "1:2:3:4:5:6:7:8", "1:0:0:2::3", "1:0:2::3:0:4", "::ffff:1.2.3.4", "2001:db8::1" };
    for (texts) |t| try expectFormat(t, Ip.parse(t).?);
}

test "ip parse variants" {
    try expectFormat("::102:304", Ip.parse("::0102:0304").?);
    try expectFormat("::ffff:1.2.3.4", Ip.parse("::ffff:1.2.3.4").?);
    try expectFormat("1:2:3:4:5:6:102:304", Ip.parse("1:2:3:4:5:6:1.2.3.4").?);
    try std.testing.expect(Ip.parse("1:2:3:4:5:6:7::").?.eql(Ip.parse("1:2:3:4:5:6:7:0").?));
    try std.testing.expect(Ip.parse("A::B").?.eql(Ip.parse("a:0:0:0:0:0:0:b").?));
}

test "ip parse invalid" {
    const invalid = [_][]const u8{ "", "1.2.3", "1.2.3.4.5", "01.2.3.4", "1.2.3.-4", ":", ":::", "1:::2", "1::2::3", ":1::2", "1::2:", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7:8::", "12345::1", "g::1", "::1.2.3", "1.2.3.4::", "::1.2.3.4:5" };
    for (invalid) |t| try std.testing.expect(Ip.parse(t) == null);
}

test "format_addr" {
    var buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    const ia = try Ia.parse("1-ff00:0:110");
    try write(&w, .{ .ip = .{ .v4 = .{ 10, 0, 0, 1 } }, .port = 8080 }, ia);
    try std.testing.expectEqualStrings("1-ff00:0:110,10.0.0.1:8080", w.buffered());
    w = .fixed(&buf);
    try write(&w, .{ .ip = Ip.parse("fd00::1").?, .port = 8080 }, ia);
    try std.testing.expectEqualStrings("1-ff00:0:110,fd00::1:8080", w.buffered());
    try expectFormat("10.0.0.1:80", SocketAddr{ .ip = .{ .v4 = .{ 10, 0, 0, 1 } }, .port = 80 });
    try expectFormat("[::1]:80", SocketAddr{ .ip = Ip.parse("::1").?, .port = 80 });
}

test "family raw" {
    try std.testing.expectEqual(AddrFamily.inet, try AddrFamily.fromRaw(sys.AF_INET));
    try std.testing.expectEqual(AddrFamily.inet6, try AddrFamily.fromRaw(sys.AF_INET6));
    try std.testing.expectEqual(@as(c_int, sys.AF_INET6), AddrFamily.inet6.toRaw());
    try std.testing.expectEqual(AddrFamily.inet6, AddrFamily.of(Ip.parse("::1").?));
}
