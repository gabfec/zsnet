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

//! C API: errors, IAs and addresses. Owner: FOUND.
//!
//! Exports (declared in include/scion/scion.h and internal/util/addr.h):
//!   scion_strerror, scion_ia_parse, scion_ia_str, scion_ia_print, scion_addr_print,
//!   scion_addr_parse, scion_addr_from_ip
//!
//! Every function is `export fn name(...) callconv(.c)` with the signature of the header, converting the C types with
//! `util/sockaddr.zig` and mapping errors with `error.code`.

const std = @import("std");
const sys = @import("../sys.zig");
const err = @import("../error.zig");
const addr_mod = @import("../addr.zig");
const sockaddr = @import("../util/sockaddr.zig");
const Ia = @import("../ia.zig").Ia;
const IA_STRLEN = @import("../ia.zig").IA_STRLEN;

/// Returns the string representation of an error.
export fn scion_strerror(code: c_int) callconv(.c) [*:0]const u8 {
    return err.strerror(code).ptr;
}

/// Parses an IA string of `len` bytes (no terminating NUL needed).
export fn scion_ia_parse(str: [*]const u8, len: usize, ia: *u64) callconv(.c) c_int {
    const parsed = Ia.parse(str[0..len]) catch |e| return err.code(e);
    ia.* = parsed.raw();
    return 0;
}

/// Gets the string representation of an IA, `buflen` includes the terminating NUL.
export fn scion_ia_str(ia: u64, buf: [*]u8, buflen: usize) callconv(.c) c_int {
    var text: [IA_STRLEN]u8 = undefined;
    const s = Ia.fromRaw(ia).str(&text);
    if (buflen < s.len + 1) return err.code(error.BufTooSmall);
    @memcpy(buf[0..s.len], s);
    buf[s.len] = 0;
    return 0;
}

/// Prints an IA to stdout.
export fn scion_ia_print(ia: u64) callconv(.c) void {
    sys.print("{f}", .{Ia.fromRaw(ia)});
}

/// Prints a SCION address pair to stdout: "<IA>,<IP>:<port>", IPv6 without brackets.
export fn scion_addr_print(addr: *const sys.sockaddr, ia: u64) callconv(.c) void {
    std.debug.assert(@intFromPtr(addr) != 0);
    // The family tells the size of the address
    const family: c_int = addr.family;
    const len: usize = if (family == sys.AF_INET)
        @sizeOf(sys.sockaddr_in)
    else if (family == sys.AF_INET6)
        @sizeOf(sys.sockaddr_in6)
    else
        0;
    const parsed = sockaddr.fromRaw(addr, @intCast(len)) catch {
        sys.print("{f},UNKNOWN ADDR TYPE", .{Ia.fromRaw(ia)});
        return;
    };
    sys.print("{f},{f}:{d}", .{ Ia.fromRaw(ia), parsed.ip, parsed.port });
}

/// Parses a SCION address of the form `<ISD-AS>,<IP>`; `addr` has room for `*addrlen` bytes, and `*addrlen` is the
/// size of the address when the function returns.
export fn scion_addr_parse(str: [*:0]const u8, port: u16, ia: *u64, addr: *sys.sockaddr, addrlen: *sys.socklen_t) callconv(.c) c_int {
    const parsed = addr_mod.parse(std.mem.span(str), port) catch |e| return err.code(e);
    // The address must fit into the buffer of the caller
    const needed: usize = switch (parsed.addr.ip) {
        .v4 => @sizeOf(sys.sockaddr_in),
        .v6 => @sizeOf(sys.sockaddr_in6),
    };
    if (addrlen.* < needed) return err.code(error.AddrInvalid);
    sockaddr.copyOut(parsed.addr, addr, addrlen) catch |e| return err.code(e);
    ia.* = parsed.ia.raw();
    return 0;
}

/// Creates a socket address from the text of an IP address of the family, the wildcard address if `ip` is NULL.
export fn scion_addr_from_ip(family: c_int, ip: ?[*:0]const u8, port: u16, addr: *sys.sockaddr_storage, addrlen: *sys.socklen_t) callconv(.c) c_int {
    addr.* = std.mem.zeroes(sys.sockaddr_storage);
    const fam = addr_mod.AddrFamily.fromRaw(family) catch |e| return err.code(e);
    const text: ?[]const u8 = if (ip) |p| std.mem.span(p) else null;
    const sock_addr = addr_mod.fromIp(fam, text, port) catch |e| return err.code(e);
    const raw = sockaddr.toRaw(sock_addr);
    addr.* = raw.storage;
    addrlen.* = raw.len;
    return 0;
}

// ---------------------------------------------------------------------------------------------------------------
// Tests: the exported functions, called the way a C program does (the tests of csnet's test_addr.c)

fn rawFamily(a: *const sys.sockaddr_storage) c_int {
    const sa: *const sys.sockaddr = @ptrCast(a);
    return sa.family;
}

test "test_parse_ipv4" {
    var storage: sys.sockaddr_storage = undefined;
    var addr_len: sys.socklen_t = @sizeOf(sys.sockaddr_storage);
    var ia: u64 = undefined;
    try std.testing.expectEqual(@as(c_int, 0), scion_addr_parse("1-ff00:0:133,127.0.0.100", 30041, &ia, @ptrCast(&storage), &addr_len));

    var expected_ia: u64 = undefined;
    try std.testing.expectEqual(@as(c_int, 0), scion_ia_parse("1-ff00:0:133", 12, &expected_ia));
    try std.testing.expectEqual(expected_ia, ia);

    const sin: *const sys.sockaddr_in = @ptrCast(&storage);
    try std.testing.expectEqual(@as(c_int, sys.AF_INET), @as(c_int, sin.family));
    try std.testing.expectEqual(@as(u16, 30041), std.mem.bigToNative(u16, sin.port));
    try std.testing.expectEqual(@as(u32, 0x7f000064), std.mem.bigToNative(u32, sin.addr));
    try std.testing.expectEqual(@as(sys.socklen_t, @sizeOf(sys.sockaddr_in)), addr_len);
}

test "test_parse_ipv6" {
    var storage: sys.sockaddr_storage = undefined;
    var addr_len: sys.socklen_t = @sizeOf(sys.sockaddr_storage);
    var ia: u64 = undefined;
    try std.testing.expectEqual(@as(c_int, 0), scion_addr_parse("2-ff00:0:222,fd00:f00d:cafe::7f00:55", 1234, &ia, @ptrCast(&storage), &addr_len));
    try std.testing.expectEqual(@as(u64, 0x2ff0000000222), ia);

    const sin6: *const sys.sockaddr_in6 = @ptrCast(&storage);
    const expected: [16]u8 = .{ 0xfd, 0x00, 0xf0, 0x0d, 0xca, 0xfe, 0, 0, 0, 0, 0, 0, 0x7f, 0x00, 0x00, 0x55 };
    try std.testing.expectEqual(@as(c_int, sys.AF_INET6), @as(c_int, sin6.family));
    try std.testing.expectEqual(@as(u16, 1234), std.mem.bigToNative(u16, sin6.port));
    try std.testing.expectEqualSlices(u8, &expected, &sin6.addr);
    try std.testing.expectEqual(@as(sys.socklen_t, @sizeOf(sys.sockaddr_in6)), addr_len);
}

test "test_parse_invalid" {
    const invalid = [_][:0]const u8{
        "",
        "1-ff00:0:133",
        "1-ff00:0:133,",
        ",127.0.0.1",
        "1-ff00:0:133,not-an-ip",
        "not-an-ia,127.0.0.1",
        "1-ff00:0:133,127.0.0.256",
    };
    for (invalid) |s| {
        var storage: sys.sockaddr_storage = undefined;
        var addr_len: sys.socklen_t = @sizeOf(sys.sockaddr_storage);
        var ia: u64 = undefined;
        try std.testing.expectEqual(err.code(error.AddrInvalid), scion_addr_parse(s, 1, &ia, @ptrCast(&storage), &addr_len));
    }
}

test "test_parse_address_buffer_too_small" {
    var storage: sys.sockaddr_in = undefined;
    var addr_len: sys.socklen_t = @sizeOf(sys.sockaddr_in);
    var ia: u64 = undefined;
    // An IPv6 address does not fit into a sockaddr_in
    try std.testing.expectEqual(err.code(error.AddrInvalid), scion_addr_parse("1-ff00:0:133,fd00::1", 1, &ia, @ptrCast(&storage), &addr_len));
}

test "test_from_ip" {
    var storage: sys.sockaddr_storage = undefined;
    var addr_len: sys.socklen_t = undefined;

    try std.testing.expectEqual(@as(c_int, 0), scion_addr_from_ip(sys.AF_INET, "10.1.2.3", 80, &storage, &addr_len));
    const sin: *const sys.sockaddr_in = @ptrCast(&storage);
    try std.testing.expectEqual(@as(c_int, sys.AF_INET), rawFamily(&storage));
    try std.testing.expectEqual(@as(u16, 80), std.mem.bigToNative(u16, sin.port));
    try std.testing.expectEqual(@as(u32, 0x0a010203), std.mem.bigToNative(u32, sin.addr));
    try std.testing.expectEqual(@as(sys.socklen_t, @sizeOf(sys.sockaddr_in)), addr_len);

    try std.testing.expectEqual(@as(c_int, 0), scion_addr_from_ip(sys.AF_INET6, "fd00::2", 81, &storage, &addr_len));
    const sin6: *const sys.sockaddr_in6 = @ptrCast(&storage);
    try std.testing.expectEqual(@as(c_int, sys.AF_INET6), rawFamily(&storage));
    try std.testing.expectEqual(@as(u16, 81), std.mem.bigToNative(u16, sin6.port));
    try std.testing.expectEqualSlices(u8, &.{ 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 }, &sin6.addr);
    try std.testing.expectEqual(@as(sys.socklen_t, @sizeOf(sys.sockaddr_in6)), addr_len);
}

test "test_from_ip_wildcard" {
    var storage: sys.sockaddr_storage = undefined;
    var addr_len: sys.socklen_t = undefined;

    try std.testing.expectEqual(@as(c_int, 0), scion_addr_from_ip(sys.AF_INET, null, 0, &storage, &addr_len));
    const sin: *const sys.sockaddr_in = @ptrCast(&storage);
    try std.testing.expectEqual(@as(u32, 0), sin.addr);
    try std.testing.expectEqual(@as(u16, 0), sin.port);

    try std.testing.expectEqual(@as(c_int, 0), scion_addr_from_ip(sys.AF_INET6, null, 30041, &storage, &addr_len));
    const sin6: *const sys.sockaddr_in6 = @ptrCast(&storage);
    try std.testing.expect(std.mem.allEqual(u8, &sin6.addr, 0));
    try std.testing.expectEqual(@as(u16, 30041), std.mem.bigToNative(u16, sin6.port));
}

test "test_from_ip_invalid" {
    var storage: sys.sockaddr_storage = undefined;
    var addr_len: sys.socklen_t = undefined;

    // The address does not belong to the family.
    try std.testing.expectEqual(err.code(error.AddrInvalid), scion_addr_from_ip(sys.AF_INET, "fd00::2", 1, &storage, &addr_len));
    try std.testing.expectEqual(err.code(error.AddrInvalid), scion_addr_from_ip(sys.AF_INET6, "10.1.2.3", 1, &storage, &addr_len));
    try std.testing.expectEqual(err.code(error.AddrInvalid), scion_addr_from_ip(sys.AF_INET, "garbage", 1, &storage, &addr_len));
    try std.testing.expectEqual(err.code(error.AddrFamilyUnknown), scion_addr_from_ip(12345, "10.1.2.3", 1, &storage, &addr_len));
}

test "scion_strerror" {
    try std.testing.expectEqualStrings("no paths", std.mem.span(scion_strerror(-3)));
    try std.testing.expectEqualStrings("unknown error", std.mem.span(scion_strerror(-12345)));
    try std.testing.expectEqualStrings("invalid ISD AS string", std.mem.span(scion_strerror(err.code(error.InvalidIsdAsStr))));
}

test "scion_ia_parse_str" {
    var ia: u64 = undefined;
    try std.testing.expectEqual(@as(c_int, 0), scion_ia_parse("71-88", 5, &ia));
    try std.testing.expectEqual(@as(u64, 0x47000000000058), ia);
    // The length is the length of the text, the text needs no NUL
    try std.testing.expectEqual(@as(c_int, 0), scion_ia_parse("2-ff00:0:222xyz", 12, &ia));
    try std.testing.expectEqual(@as(u64, 0x2ff0000000222), ia);
    try std.testing.expectEqual(err.code(error.InvalidIsdAsStr), scion_ia_parse("2-", 2, &ia));
    try std.testing.expectEqual(err.code(error.InvalidIsdAsStr), scion_ia_parse("", 0, &ia));

    var buf: [IA_STRLEN]u8 = undefined;
    try std.testing.expectEqual(@as(c_int, 0), scion_ia_str(0x2ff0000000222, &buf, buf.len));
    try std.testing.expectEqualStrings("2-ff00:0:222", std.mem.sliceTo(&buf, 0));
    // The buffer must fit the text and the NUL
    try std.testing.expectEqual(@as(c_int, 0), scion_ia_str(0x2ff0000000222, &buf, 13));
    try std.testing.expectEqual(err.code(error.BufTooSmall), scion_ia_str(0x2ff0000000222, &buf, 12));
    try std.testing.expectEqual(@as(c_int, 0), scion_ia_str(std.math.maxInt(u64), &buf, buf.len));
}

test "print functions do not crash" {
    scion_ia_print(0x2ff0000000222);
    var storage: sys.sockaddr_storage = undefined;
    var addr_len: sys.socklen_t = undefined;
    _ = scion_addr_from_ip(sys.AF_INET, "10.0.0.1", 80, &storage, &addr_len);
    scion_addr_print(@ptrCast(&storage), 0x2ff0000000222);
    _ = scion_addr_from_ip(sys.AF_INET6, "fd00::1", 80, &storage, &addr_len);
    scion_addr_print(@ptrCast(&storage), 0x2ff0000000222);
    const sa: *sys.sockaddr = @ptrCast(&storage);
    sa.family = 200;
    scion_addr_print(sa, 0x2ff0000000222);
    sys.print("\n", .{});
}
