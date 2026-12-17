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

//! A reader of DER encodings (the subset of ASN.1 that certificates, TRCs and CMS use), with the checks of the ASN.1
//! functions of mbedTLS that csnet uses (`mbedtls_asn1_get_tag`, `_get_int`, `_get_bool`, `_get_alg`). The elements
//! point into the buffer, nothing is allocated.

const std = @import("std");

pub const DerError = error{Malformed};

pub const BOOLEAN: u8 = 0x01;
pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const NULL: u8 = 0x05;
pub const OID: u8 = 0x06;
pub const UTC_TIME: u8 = 0x17;
pub const GENERALIZED_TIME: u8 = 0x18;
pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;
pub const CONTEXT_SPECIFIC: u8 = 0x80;
pub const CONSTRUCTED: u8 = 0x20;

/// An element: its tag, its content and the whole encoding (tag, length and content).
pub const Element = struct {
    tag: u8,
    content: []const u8,
    raw: []const u8,

    /// A reader of the elements in the content (of a SEQUENCE or SET).
    pub fn reader(self: Element) Reader {
        return Reader.init(self.content);
    }
};

/// Reads the elements of a buffer one after the other.
pub const Reader = struct {
    buf: []const u8,
    pos: usize = 0,

    pub fn init(buf: []const u8) Reader {
        return .{ .buf = buf };
    }

    pub fn atEnd(self: *const Reader) bool {
        return self.pos >= self.buf.len;
    }

    /// The tag of the next element, null at the end.
    pub fn peekTag(self: *const Reader) ?u8 {
        return if (self.atEnd()) null else self.buf[self.pos];
    }

    /// The rest of the buffer.
    pub fn rest(self: *const Reader) []const u8 {
        return self.buf[self.pos..];
    }

    /// Reads the next element, whatever its tag. Lengths in the long form of up to 4 bytes are read, the indefinite
    /// length is not allowed in DER.
    pub fn next(self: *Reader) DerError!Element {
        const start = self.pos;
        if (self.buf.len - self.pos < 2) return error.Malformed;
        const tag = self.buf[self.pos];
        var p = self.pos + 1;
        var len: usize = self.buf[p];
        p += 1;
        if (len & 0x80 != 0) {
            const n = len & 0x7f;
            if (n == 0 or n > 4 or self.buf.len - p < n) return error.Malformed;
            len = 0;
            for (self.buf[p..][0..n]) |b| len = (len << 8) | b;
            p += n;
        }
        if (self.buf.len - p < len) return error.Malformed;
        self.pos = p + len;
        return .{ .tag = tag, .content = self.buf[p..][0..len], .raw = self.buf[start..self.pos] };
    }

    /// Reads the next element, which must have the tag.
    pub fn expect(self: *Reader, tag: u8) DerError!Element {
        const e = try self.next();
        if (e.tag != tag) return error.Malformed;
        return e;
    }

    /// Reads the next element if it has the tag, else nothing (for OPTIONAL and DEFAULT elements).
    pub fn optional(self: *Reader, tag: u8) DerError!?Element {
        if (self.peekTag() != tag) return null;
        return try self.next();
    }

    /// An INTEGER that fits a non-negative `int`, as `mbedtls_asn1_get_int` reads it.
    pub fn int(self: *Reader) DerError!i32 {
        return intOf(try self.expect(INTEGER));
    }

    /// A BOOLEAN.
    pub fn boolean(self: *Reader) DerError!bool {
        const e = try self.expect(BOOLEAN);
        if (e.content.len != 1) return error.Malformed;
        return e.content[0] != 0;
    }

    /// An AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER, parameters ANY OPTIONAL }: the content of
    /// the OID and the parameters (null if there are none).
    pub fn algorithm(self: *Reader) DerError!struct { oid: []const u8, params: ?Element } {
        var r = (try self.expect(SEQUENCE)).reader();
        const id = (try r.expect(OID)).content;
        const params: ?Element = if (r.atEnd()) null else try r.next();
        if (!r.atEnd()) return error.Malformed;
        return .{ .oid = id, .params = params };
    }
};

/// The value of an INTEGER element: non-negative and fitting an `int`, as `mbedtls_asn1_get_int` reads it.
pub fn intOf(e: Element) DerError!i32 {
    var c = e.content;
    // 0 must be encoded as one byte, and negative integers are rejected
    if (c.len == 0 or c[0] & 0x80 != 0) return error.Malformed;
    while (c.len > 0 and c[0] == 0) c = c[1..];
    if (c.len > 4 or (c.len == 4 and c[0] & 0x80 != 0)) return error.Malformed;
    var v: u32 = 0;
    for (c) |b| v = (v << 8) | b;
    return @intCast(v);
}

/// Encodes an OID given as a comptime string of dotted decimal numbers, e.g. `oid("1.2.840.10045.4.3.2")`.
pub fn oid(comptime dotted: []const u8) []const u8 {
    return comptime blk: {
        var numbers: [32]u64 = undefined;
        var count: usize = 0;
        var it = std.mem.splitScalar(u8, dotted, '.');
        while (it.next()) |part| : (count += 1) numbers[count] = std.fmt.parseInt(u64, part, 10) catch unreachable;
        var out: [64]u8 = undefined;
        var len: usize = 0;
        out[0] = @intCast(numbers[0] * 40 + numbers[1]);
        len = 1;
        for (numbers[2..count]) |n| {
            var tmp: [10]u8 = undefined;
            var t: usize = 0;
            var v = n;
            while (true) {
                tmp[t] = @intCast(v & 0x7f);
                t += 1;
                v >>= 7;
                if (v == 0) break;
            }
            while (t > 0) {
                t -= 1;
                out[len] = tmp[t] | (if (t > 0) 0x80 else 0);
                len += 1;
            }
        }
        const final = out[0..len].*;
        break :blk &final;
    };
}

/// Days since 1970-01-01 of a date, see https://howardhinnant.github.io/date_algorithms.html
fn daysFromCivil(year_in: i64, month: i64, day: i64) i64 {
    const year = year_in - @intFromBool(month <= 2);
    const era = @divTrunc(if (year >= 0) year else year - 399, 400);
    const year_of_era = year - era * 400;
    const day_of_year = @divTrunc(153 * (if (month > 2) month - 3 else month + 9) + 2, 5) + day - 1;
    const day_of_era = year_of_era * 365 + @divTrunc(year_of_era, 4) - @divTrunc(year_of_era, 100) + day_of_year;
    return era * 146097 + day_of_era - 719468;
}

/// The Unix time of a date and time (UTC).
pub fn unixTime(year: i64, month: i64, day: i64, hour: i64, min: i64, sec: i64) i64 {
    return daysFromCivil(year, month, day) * 86400 + hour * 3600 + min * 60 + sec;
}

fn digits(s: []const u8) DerError!i64 {
    var v: i64 = 0;
    for (s) |c| {
        if (c < '0' or c > '9') return error.Malformed;
        v = v * 10 + (c - '0');
    }
    return v;
}

/// A time of the form YYYYMMDDHHMMSSZ (GeneralizedTime) or YYMMDDHHMMSSZ (UTCTime, 1950 to 2049), the forms that DER
/// allows, as a Unix time.
pub fn timeOf(e: Element) DerError!i64 {
    const c = e.content;
    const year_len: usize = switch (e.tag) {
        GENERALIZED_TIME => 4,
        UTC_TIME => 2,
        else => return error.Malformed,
    };
    if (c.len != year_len + 11 or c[c.len - 1] != 'Z') return error.Malformed;
    var year = try digits(c[0..year_len]);
    if (year_len == 2) year += if (year < 50) 2000 else 1900;
    const f = c[year_len..];
    const month = try digits(f[0..2]);
    const day = try digits(f[2..4]);
    const hour = try digits(f[4..6]);
    const min = try digits(f[6..8]);
    const sec = try digits(f[8..10]);
    if (month < 1 or month > 12 or day < 1 or day > 31 or hour > 23 or min > 59 or sec > 59) return error.Malformed;
    return unixTime(year, month, day, hour, min, sec);
}

// The base64 decoder of PEM bodies. A constant, because its tables take 4.6 KB that would otherwise be built on the
// stack at every call.
const pem_decoder = std.base64.standard.decoderWithIgnore(" \t\r\n");

/// Decodes the base64 content of the first PEM block with the label (e.g. "CERTIFICATE") that starts at or after
/// `start` into `out` (allocated by the caller, at least as long as the input). Returns the decoded bytes and the
/// position after the block, null if there is no further block.
pub fn pemBlock(text: []const u8, start: usize, comptime label: []const u8, out: []u8) DerError!?struct { der: []u8, end: usize } {
    const begin = "-----BEGIN " ++ label ++ "-----";
    const end_marker = "-----END " ++ label ++ "-----";
    const b = std.mem.indexOfPos(u8, text, start, begin) orelse return null;
    const body_start = b + begin.len;
    const e = std.mem.indexOfPos(u8, text, body_start, end_marker) orelse return error.Malformed;
    const n = pem_decoder.decode(out, text[body_start..e]) catch return error.Malformed;
    return .{ .der = out[0..n], .end = e + end_marker.len };
}

const testing = std.testing;

test "der: lengths, integers and booleans" {
    var r = Reader.init(&.{ 0x02, 0x01, 0x05, 0x01, 0x01, 0xff, 0x30, 0x81, 0x02, 0x05, 0x00 });
    try testing.expectEqual(@as(i32, 5), try r.int());
    try testing.expect(try r.boolean());
    const seq = try r.expect(SEQUENCE);
    try testing.expectEqual(@as(usize, 2), seq.content.len);
    try testing.expect(r.atEnd());

    // negative, too long, truncated
    var neg = Reader.init(&.{ 0x02, 0x01, 0x80 });
    try testing.expectError(error.Malformed, neg.int());
    var big = Reader.init(&.{ 0x02, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00 });
    try testing.expectError(error.Malformed, big.int());
    var leading_zero = Reader.init(&.{ 0x02, 0x05, 0x00, 0x7f, 0xff, 0xff, 0xff });
    try testing.expectEqual(@as(i32, std.math.maxInt(i32)), try leading_zero.int());
    var short = Reader.init(&.{ 0x30, 0x05, 0x00 });
    try testing.expectError(error.Malformed, short.next());
}

test "der: oids and times" {
    try testing.expectEqualSlices(u8, "\x2a\x86\x48\xce\x3d\x04\x03\x02", oid("1.2.840.10045.4.3.2"));
    try testing.expectEqualSlices(u8, "\x2b\x06\x01\x04\x01\x83\xb0\x1c\x01\x02\x01", oid("1.3.6.1.4.1.55324.1.2.1"));
    try testing.expectEqual(@as(i64, 1794410064), try timeOf(.{ .tag = GENERALIZED_TIME, .content = "20261111151424Z", .raw = "" }));
    try testing.expectEqual(@as(i64, 1794410064), try timeOf(.{ .tag = UTC_TIME, .content = "261111151424Z", .raw = "" }));
    try testing.expectError(error.Malformed, timeOf(.{ .tag = GENERALIZED_TIME, .content = "20261311151424Z", .raw = "" }));
}
