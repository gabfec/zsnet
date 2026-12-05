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

//! The messages of the endhost API (proto/proto/endhost/v1/*.proto, scionproto/scion pull request 5037), encoded and
//! decoded by hand with `../protobuf.zig`. Like csnet, which generates them with protoc-gen-c without the `optional`
//! of proto3 (csnet dcfd7d4), a field with the value 0 is not encoded, also the optional `isd_as` of
//! `ListUnderlaysRequest`. The `base` of `GetTrcRequest` (`base_` in csnet) is the field 2.

const std = @import("std");
const sys = @import("../../sys.zig");
const Error = @import("../../error.zig").Error;
const pb = @import("../protobuf.zig");

const gpa = sys.allocator;

/// The procedures of the endhost API.
pub const LIST_UNDERLAYS = "/scion.endhost.v1.UnderlayService/ListUnderlays";
pub const LIST_SEGMENTS = "/scion.endhost.v1.SegmentsService/ListSegments";
pub const LIST_CHAINS = "/scion.endhost.v1.TrustService/ListChains";
pub const GET_TRC = "/scion.endhost.v1.TrustService/GetTrc";

/// The fields of the up, down and core segments of a `ListSegmentsResponse`.
pub const UP_SEGMENTS = 1;
pub const DOWN_SEGMENTS = 2;
pub const CORE_SEGMENTS = 3;

/// `ListUnderlaysRequest`: the local AS, 0 asks for all the local ASes.
pub fn encodeListUnderlaysRequest(out: *std.ArrayList(u8), isd_as: u64) Error!void {
    try pb.putVarintField(out, 1, isd_as);
}

/// `ListSegmentsRequest`, without a page size or token.
pub fn encodeListSegmentsRequest(out: *std.ArrayList(u8), src_isd_as: u64, dst_isd_as: u64) Error!void {
    try pb.putVarintField(out, 1, src_isd_as);
    try pb.putVarintField(out, 2, dst_isd_as);
}

/// `ListChainsRequest` with one `Subject`, the chains that are valid from `valid_since` to `valid_until`.
pub fn encodeListChainsRequest(
    out: *std.ArrayList(u8),
    isd_as: u64,
    subject_key_id: []const u8,
    valid_until: u32,
    valid_since: u32,
) Error!void {
    var subject: std.ArrayList(u8) = .empty;
    defer subject.deinit(gpa);
    try pb.putVarintField(&subject, 1, isd_as);
    if (subject_key_id.len > 0) try pb.putBytesField(&subject, 2, subject_key_id);
    try pb.putBytesField(out, 1, subject.items);
    try pb.putVarintField(out, 2, valid_until);
    try pb.putVarintField(out, 3, valid_since);
}

/// `GetTrcRequest`
pub fn encodeGetTrcRequest(out: *std.ArrayList(u8), isd: u32, base: u64, serial: u64) Error!void {
    try pb.putVarintField(out, 1, isd);
    try pb.putVarintField(out, 2, base);
    try pb.putVarintField(out, 3, serial);
}

/// The `udp` of a `ListUnderlaysResponse` (an `UdpUnderlay`), null if it has none.
pub fn udpUnderlay(response: []const u8) Error!?[]const u8 {
    var udp: ?[]const u8 = null;
    var r = pb.Reader.init(response);
    while (try r.next()) |f| switch (f.number) {
        1 => udp = try pb.Reader.expectBytes(f),
        2 => _ = try pb.Reader.expectBytes(f),
        else => {},
    };
    return udp;
}

/// The fields of an `UdpUnderlay`.
pub const UDP_ROUTERS = 1;
pub const UDP_LOCAL_ASES = 2;

/// `LocalAs`
pub const LocalAs = struct {
    isd_as: u64 = 0,
    mtu: u32 = 0,

    pub fn decode(bytes: []const u8) Error!LocalAs {
        var m: LocalAs = .{};
        var r = pb.Reader.init(bytes);
        while (try r.next()) |f| switch (f.number) {
            1 => m.isd_as = try pb.Reader.expectVarint(f),
            2 => m.mtu = @truncate(try pb.Reader.expectVarint(f)),
            else => {},
        };
        return m;
    }
};

/// `Router`: the interfaces are the encoded field 3 (packed or not), see `Router.interfaces`.
pub const Router = struct {
    isd_as: u64 = 0,
    address: []const u8 = &.{},
    bytes: []const u8 = &.{},

    pub fn decode(bytes: []const u8) Error!Router {
        var m: Router = .{ .bytes = bytes };
        var r = pb.Reader.init(bytes);
        while (try r.next()) |f| switch (f.number) {
            1 => m.isd_as = try pb.Reader.expectVarint(f),
            2 => m.address = try pb.Reader.expectBytes(f),
            3 => _ = try interfaceValues(f, null),
            4 => _ = try pb.Reader.expectBytes(f),
            else => {},
        };
        return m;
    }

    /// Appends the interfaces of the router to `out` (if not null) and returns their number.
    pub fn interfaces(self: Router, out: ?[]u64) Error!usize {
        var n: usize = 0;
        var r = pb.Reader.init(self.bytes);
        while (try r.next()) |f| {
            if (f.number != 3) continue;
            n += try interfaceValues(f, if (out) |o| o[n..] else null);
        }
        return n;
    }
};

// The values of a repeated uint32 field: one varint, or packed varints in a length delimited field
fn interfaceValues(f: pb.Field, out: ?[]u64) Error!usize {
    if (f.wire == .varint) {
        if (out) |o| o[0] = @as(u32, @truncate(f.value));
        return 1;
    }
    const packed_bytes = try pb.Reader.expectBytes(f);
    var n: usize = 0;
    var pos: usize = 0;
    while (pos < packed_bytes.len) : (n += 1) {
        var value: u64 = 0;
        var shift: u7 = 0;
        while (true) {
            if (pos >= packed_bytes.len or shift > 63) return error.ControlServiceResponseInvalid;
            const b = packed_bytes[pos];
            pos += 1;
            value |= @as(u64, b & 0x7f) << @intCast(shift);
            if (b & 0x80 == 0) break;
            shift += 7;
        }
        if (out) |o| o[n] = @as(u32, @truncate(value));
    }
    return n;
}

/// The `as_cert` and `ca_cert` of a `Chain` of a `ListChainsResponse` (field 1).
pub const Chain = struct {
    as_cert: []const u8 = &.{},
    ca_cert: []const u8 = &.{},

    pub fn decode(bytes: []const u8) Error!Chain {
        var m: Chain = .{};
        var r = pb.Reader.init(bytes);
        while (try r.next()) |f| switch (f.number) {
            1 => _ = try pb.Reader.expectBytes(f),
            2 => m.as_cert = try pb.Reader.expectBytes(f),
            3 => m.ca_cert = try pb.Reader.expectBytes(f),
            else => {},
        };
        return m;
    }
};

/// The `trc` of a `GetTrcResponse`, empty if the endhost API does not have the TRC.
pub fn trcOfResponse(bytes: []const u8) Error![]const u8 {
    var trc: []const u8 = &.{};
    var r = pb.Reader.init(bytes);
    while (try r.next()) |f| {
        if (f.number == 1) trc = try pb.Reader.expectBytes(f);
    }
    return trc;
}

const testing = std.testing;

// The bytes are those of protoc-gen-c (csnet)
test "endhost proto: requests" {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    // The optional isd_as with the value 0 is not encoded: an empty request asks for all the local ASes
    try encodeListUnderlaysRequest(&out, 0);
    try testing.expectEqual(@as(usize, 0), out.items.len);
    try encodeListUnderlaysRequest(&out, 0x1ff0000000111);
    try testing.expectEqualSlices(u8, &.{ 0x08, 0x91, 0x82, 0x80, 0x80, 0x80, 0xe0, 0x7f }, out.items);

    out.clearRetainingCapacity();
    try encodeGetTrcRequest(&out, 1, 1, 2);
    try testing.expectEqualSlices(u8, &.{ 0x08, 0x01, 0x10, 0x01, 0x18, 0x02 }, out.items);

    out.clearRetainingCapacity();
    try encodeListChainsRequest(&out, 0x1ff0000000133, &.{ 1, 2, 3 }, 7, 5);
    try testing.expectEqualSlices(u8, &.{ 0x0a, 0x0d, 0x08, 0xb3, 0x82, 0x80, 0x80, 0x80, 0xe0, 0x7f, 0x12, 0x03, 1, 2, 3, 0x10, 7, 0x18, 5 }, out.items);

    out.clearRetainingCapacity();
    try encodeListSegmentsRequest(&out, 1, 2);
    try testing.expectEqualSlices(u8, &.{ 0x08, 0x01, 0x10, 0x02 }, out.items);
}

test "endhost proto: the interfaces of a router, packed or not" {
    var router: std.ArrayList(u8) = .empty;
    defer router.deinit(gpa);
    try pb.putVarintField(&router, 1, 5);
    try pb.putBytesField(&router, 2, "192.0.2.1:30042");
    try pb.putBytesField(&router, 3, &.{ 1, 0x80, 0x01 });
    try pb.putVarintField(&router, 3, 7);
    const r = try Router.decode(router.items);
    try testing.expectEqual(@as(u64, 5), r.isd_as);
    try testing.expectEqualStrings("192.0.2.1:30042", r.address);
    var ifids: [3]u64 = undefined;
    try testing.expectEqual(@as(usize, 3), try r.interfaces(null));
    _ = try r.interfaces(&ifids);
    try testing.expectEqualSlices(u64, &.{ 1, 128, 7 }, &ifids);
    // a truncated packed varint
    try testing.expectError(error.ControlServiceResponseInvalid, Router.decode(&.{ 0x1a, 0x01, 0x80 }));
}
