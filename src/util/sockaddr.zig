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

//! Conversions between `SocketAddr` and the C socket address structures of the platform (csnet: lib/util/addr.c,
//! the sockaddr handling of socket.c).

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const addr_mod = @import("../addr.zig");
const SocketAddr = addr_mod.SocketAddr;
const Ip = addr_mod.Ip;

/// A socket address in the C layout and its length.
pub const Raw = struct {
    storage: sys.sockaddr_storage,
    len: sys.socklen_t,

    pub fn ptr(self: *const Raw) *const sys.sockaddr {
        return @ptrCast(&self.storage);
    }
};

/// Builds the C address (`sockaddr_in` or `sockaddr_in6`, with the `len` byte where the platform has one).
pub fn toRaw(addr: SocketAddr) Raw {
    var storage: sys.sockaddr_storage = std.mem.zeroes(sys.sockaddr_storage);
    var len: usize = undefined;
    switch (addr.ip) {
        .v4 => |a| {
            const sin: *sys.sockaddr_in = @ptrCast(&storage);
            sin.family = @intCast(sys.AF_INET);
            sin.port = std.mem.nativeToBig(u16, addr.port);
            sin.addr = @bitCast(a);
            if (sys.sockaddr_has_len) sin.len = @sizeOf(sys.sockaddr_in);
            len = @sizeOf(sys.sockaddr_in);
        },
        .v6 => |a| {
            const sin6: *sys.sockaddr_in6 = @ptrCast(&storage);
            sin6.family = @intCast(sys.AF_INET6);
            sin6.port = std.mem.nativeToBig(u16, addr.port);
            sin6.flowinfo = std.mem.nativeToBig(u32, addr.flowinfo);
            sin6.addr = a;
            sin6.scope_id = addr.scope_id;
            if (sys.sockaddr_has_len) sin6.len = @sizeOf(sys.sockaddr_in6);
            len = @sizeOf(sys.sockaddr_in6);
        },
    }
    return .{ .storage = storage, .len = @intCast(len) };
}

/// Reads a C address. `error.AddrFamilyUnknown` for a family other than IPv4 and IPv6, `error.AddrInvalid` if `len`
/// is too short for the family.
pub fn fromRaw(addr: *const sys.sockaddr, len: sys.socklen_t) Error!SocketAddr {
    if (len < @sizeOf(sys.sa_family_t)) return error.AddrInvalid;
    const family: c_int = addr.family;
    if (family == sys.AF_INET) {
        if (len < @sizeOf(sys.sockaddr_in)) return error.AddrInvalid;
        const sin: *align(1) const sys.sockaddr_in = @ptrCast(addr);
        return .{
            .ip = .{ .v4 = @bitCast(sin.addr) },
            .port = std.mem.bigToNative(u16, sin.port),
        };
    }
    if (family == sys.AF_INET6) {
        if (len < @sizeOf(sys.sockaddr_in6)) return error.AddrInvalid;
        const sin6: *align(1) const sys.sockaddr_in6 = @ptrCast(addr);
        return .{
            .ip = .{ .v6 = sin6.addr },
            .port = std.mem.bigToNative(u16, sin6.port),
            .flowinfo = std.mem.bigToNative(u32, sin6.flowinfo),
            .scope_id = sin6.scope_id,
        };
    }
    return error.AddrFamilyUnknown;
}

/// Writes `addr` into the buffer of the caller of the C API (`scion_getsockname`, `scion_recvfrom`, ...): at most
/// `len.*` bytes are copied and `len.*` is set to the size of the address. `error.AddrBufTooSmall` if it does not fit.
pub fn copyOut(addr: SocketAddr, out: *sys.sockaddr, len: *sys.socklen_t) Error!void {
    const raw = toRaw(addr);
    if (len.* < raw.len) return error.AddrBufTooSmall;
    const dst: [*]u8 = @ptrCast(out);
    @memcpy(dst[0..raw.len], std.mem.asBytes(&raw.storage)[0..raw.len]);
    len.* = raw.len;
}

test "v4_round_trip" {
    const a: SocketAddr = .{ .ip = .{ .v4 = .{ 127, 0, 0, 100 } }, .port = 30041 };
    const raw = toRaw(a);
    try std.testing.expectEqual(@as(usize, @sizeOf(sys.sockaddr_in)), @as(usize, raw.len));
    const back = try fromRaw(raw.ptr(), raw.len);
    try std.testing.expect(a.eql(back));
}

test "v6_round_trip" {
    const a: SocketAddr = .{ .ip = Ip.parse("fd00:f00d:cafe::7f00:55").?, .port = 1234, .flowinfo = 7, .scope_id = 3 };
    const raw = toRaw(a);
    try std.testing.expectEqual(@as(usize, @sizeOf(sys.sockaddr_in6)), @as(usize, raw.len));
    const back = try fromRaw(raw.ptr(), raw.len);
    try std.testing.expect(a.eql(back));
}

test "raw layout" {
    // The bytes of the C structures: family, big endian port and address
    const raw = toRaw(.{ .ip = .{ .v4 = .{ 10, 1, 2, 3 } }, .port = 80 });
    const bytes = std.mem.asBytes(&raw.storage);
    const off: usize = if (sys.sockaddr_has_len) 2 else @sizeOf(sys.sa_family_t);
    try std.testing.expectEqualSlices(u8, &.{ 0, 80, 10, 1, 2, 3 }, bytes[off .. off + 6]);
    try std.testing.expectEqual(@as(c_int, sys.AF_INET), @as(c_int, raw.ptr().family));
    if (sys.sockaddr_has_len) try std.testing.expectEqual(@as(u8, @sizeOf(sys.sockaddr_in)), raw.ptr().len);
}

test "too_short_is_invalid" {
    const raw = toRaw(.{ .ip = .{ .v4 = .{ 127, 0, 0, 1 } }, .port = 1 });
    try std.testing.expectError(error.AddrInvalid, fromRaw(raw.ptr(), 4));
    try std.testing.expectError(error.AddrInvalid, fromRaw(raw.ptr(), 0));
}

test "unknown_family" {
    var raw = toRaw(.{ .ip = .{ .v4 = .{ 127, 0, 0, 1 } }, .port = 1 });
    const sa: *sys.sockaddr = @ptrCast(&raw.storage);
    sa.family = 200;
    try std.testing.expectError(error.AddrFamilyUnknown, fromRaw(raw.ptr(), raw.len));
}

test "copy_out" {
    const a: SocketAddr = .{ .ip = Ip.parse("::1").?, .port = 9 };
    var storage: sys.sockaddr_storage = undefined;
    var len: sys.socklen_t = @sizeOf(sys.sockaddr_storage);
    try copyOut(a, @ptrCast(&storage), &len);
    try std.testing.expectEqual(@as(sys.socklen_t, @sizeOf(sys.sockaddr_in6)), len);
    try std.testing.expect(a.eql(try fromRaw(@ptrCast(&storage), len)));

    var small: sys.socklen_t = @sizeOf(sys.sockaddr_in);
    try std.testing.expectError(error.AddrBufTooSmall, copyOut(a, @ptrCast(&storage), &small));
}
