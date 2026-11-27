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

//! HPACK (RFC 7541) header compression for `http2.zig`: an encoder that writes literal headers and a full decoder
//! (static and dynamic table, Huffman). Internal to NET.

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const huffman = @import("huffman.zig");

const gpa = sys.allocator;

/// A decoded header field; the slices are valid until the next call of the decoder.
pub const Header = struct {
    name: []const u8,
    value: []const u8,
};

/// The block is not valid HPACK (RFC 7541), or the Huffman data in it is not valid.
pub const DecodeError = error{ HpackInvalid, HuffmanInvalid, OutOfMemory };

/// The most bytes of header fields (names and values) a block may decode to.
const MAX_HEADER_BYTES = 64 * 1024;

/// The size of the dynamic table that HTTP/2 uses without a SETTINGS_HEADER_TABLE_SIZE.
pub const DEFAULT_TABLE_SIZE = 4096;

const StaticEntry = struct { name: []const u8, value: []const u8 };

/// The static table (RFC 7541, appendix A), index 1 is the first entry.
const static_table = [_]StaticEntry{
    .{ .name = ":authority", .value = "" },
    .{ .name = ":method", .value = "GET" },
    .{ .name = ":method", .value = "POST" },
    .{ .name = ":path", .value = "/" },
    .{ .name = ":path", .value = "/index.html" },
    .{ .name = ":scheme", .value = "http" },
    .{ .name = ":scheme", .value = "https" },
    .{ .name = ":status", .value = "200" },
    .{ .name = ":status", .value = "204" },
    .{ .name = ":status", .value = "206" },
    .{ .name = ":status", .value = "304" },
    .{ .name = ":status", .value = "400" },
    .{ .name = ":status", .value = "404" },
    .{ .name = ":status", .value = "500" },
    .{ .name = "accept-charset", .value = "" },
    .{ .name = "accept-encoding", .value = "gzip, deflate" },
    .{ .name = "accept-language", .value = "" },
    .{ .name = "accept-ranges", .value = "" },
    .{ .name = "accept", .value = "" },
    .{ .name = "access-control-allow-origin", .value = "" },
    .{ .name = "age", .value = "" },
    .{ .name = "allow", .value = "" },
    .{ .name = "authorization", .value = "" },
    .{ .name = "cache-control", .value = "" },
    .{ .name = "content-disposition", .value = "" },
    .{ .name = "content-encoding", .value = "" },
    .{ .name = "content-language", .value = "" },
    .{ .name = "content-length", .value = "" },
    .{ .name = "content-location", .value = "" },
    .{ .name = "content-range", .value = "" },
    .{ .name = "content-type", .value = "" },
    .{ .name = "cookie", .value = "" },
    .{ .name = "date", .value = "" },
    .{ .name = "etag", .value = "" },
    .{ .name = "expect", .value = "" },
    .{ .name = "expires", .value = "" },
    .{ .name = "from", .value = "" },
    .{ .name = "host", .value = "" },
    .{ .name = "if-match", .value = "" },
    .{ .name = "if-modified-since", .value = "" },
    .{ .name = "if-none-match", .value = "" },
    .{ .name = "if-range", .value = "" },
    .{ .name = "if-unmodified-since", .value = "" },
    .{ .name = "last-modified", .value = "" },
    .{ .name = "link", .value = "" },
    .{ .name = "location", .value = "" },
    .{ .name = "max-forwards", .value = "" },
    .{ .name = "proxy-authenticate", .value = "" },
    .{ .name = "proxy-authorization", .value = "" },
    .{ .name = "range", .value = "" },
    .{ .name = "referer", .value = "" },
    .{ .name = "refresh", .value = "" },
    .{ .name = "retry-after", .value = "" },
    .{ .name = "server", .value = "" },
    .{ .name = "set-cookie", .value = "" },
    .{ .name = "strict-transport-security", .value = "" },
    .{ .name = "transfer-encoding", .value = "" },
    .{ .name = "user-agent", .value = "" },
    .{ .name = "vary", .value = "" },
    .{ .name = "via", .value = "" },
    .{ .name = "www-authenticate", .value = "" },
};

// ---------------------------------------------------------------------------------------------------------------
// Encoder: literal header fields (with a static table index where there is one), no Huffman, no dynamic table

/// Writes the integer `value` with a prefix of `prefix_bits` bits; `first` holds the bits of the first byte that are
/// not part of the prefix (RFC 7541, section 5.1).
fn encodeInt(out: *std.ArrayList(u8), first: u8, prefix_bits: u4, value: usize) Error!void {
    const max: usize = (@as(usize, 1) << prefix_bits) - 1;
    if (value < max) {
        try out.append(gpa, first | @as(u8, @intCast(value)));
        return;
    }
    try out.append(gpa, first | @as(u8, @intCast(max)));
    var rest = value - max;
    while (rest >= 128) {
        try out.append(gpa, @as(u8, @intCast(rest & 127)) | 128);
        rest >>= 7;
    }
    try out.append(gpa, @intCast(rest));
}

fn encodeString(out: *std.ArrayList(u8), s: []const u8) Error!void {
    try encodeInt(out, 0, 7, s.len);
    try out.appendSlice(gpa, s);
}

/// Writes a header field: an indexed field if the static table has the name and the value, otherwise a literal
/// field without indexing that refers to the static table for the name if possible.
pub fn encodeHeader(out: *std.ArrayList(u8), name: []const u8, value: []const u8) Error!void {
    var name_index: usize = 0;
    for (static_table, 1..) |e, i| {
        if (!std.mem.eql(u8, e.name, name)) continue;
        if (name_index == 0) name_index = i;
        if (e.value.len > 0 and std.mem.eql(u8, e.value, value)) {
            return encodeInt(out, 0x80, 7, i);
        }
    }
    try encodeInt(out, 0x00, 4, name_index);
    if (name_index == 0) try encodeString(out, name);
    try encodeString(out, value);
}

// ---------------------------------------------------------------------------------------------------------------
// Decoder

const Entry = struct {
    /// One allocation: the name followed by the value.
    data: []u8,
    name_len: usize,

    fn name(self: Entry) []const u8 {
        return self.data[0..self.name_len];
    }
    fn value(self: Entry) []const u8 {
        return self.data[self.name_len..];
    }
    fn size(self: Entry) usize {
        return self.data.len + 32;
    }
};

/// The decoder of a connection: it holds the dynamic table, which later header blocks refer to.
pub const Decoder = struct {
    /// The dynamic table, the newest entry first.
    entries: std.ArrayList(Entry) = .empty,
    /// The size of the dynamic table in the unit of the RFC (length of name and value plus 32 per entry).
    size: usize = 0,
    /// The largest size the peer may choose: our SETTINGS_HEADER_TABLE_SIZE.
    max_size: usize,
    /// The size the peer chose with its latest dynamic table size update.
    limit: usize,
    /// The bytes of Huffman decoded strings of the current header field.
    scratch: std.ArrayList(u8) = .empty,

    pub fn init(max_table_size: usize) Decoder {
        return .{ .max_size = max_table_size, .limit = max_table_size };
    }

    pub fn deinit(self: *Decoder) void {
        for (self.entries.items) |e| gpa.free(e.data);
        self.entries.deinit(gpa);
        self.scratch.deinit(gpa);
        self.* = undefined;
    }

    fn evictTo(self: *Decoder, target: usize) void {
        while (self.size > target) {
            const e = self.entries.pop().?;
            self.size -= e.size();
            gpa.free(e.data);
        }
    }

    fn insert(self: *Decoder, name: []const u8, value: []const u8) DecodeError!void {
        const entry_size = name.len + value.len + 32;
        if (entry_size > self.limit) {
            // An entry that does not fit empties the table (RFC 7541, section 4.4)
            self.evictTo(0);
            return;
        }
        // The name may belong to an entry that is evicted below: copy before
        const data = try gpa.alloc(u8, name.len + value.len);
        errdefer gpa.free(data);
        @memcpy(data[0..name.len], name);
        @memcpy(data[name.len..], value);
        self.evictTo(self.limit - entry_size);
        try self.entries.insert(gpa, 0, .{ .data = data, .name_len = name.len });
        self.size += entry_size;
    }

    /// Starts decoding a header block: `next` returns its header fields one after the other.
    pub fn decode(self: *Decoder, block: []const u8) BlockIterator {
        return .{ .decoder = self, .block = block };
    }

    /// A string of a header field: in the block, or in the scratch buffer if it was Huffman coded.
    const Str = union(enum) {
        raw: []const u8,
        scratch: struct { start: usize, len: usize },
    };

    fn resolve(self: *const Decoder, s: Str) []const u8 {
        return switch (s) {
            .raw => |r| r,
            .scratch => |sc| self.scratch.items[sc.start..][0..sc.len],
        };
    }
};

fn decodeInt(block: []const u8, pos: *usize, prefix_bits: u4) DecodeError!usize {
    if (pos.* >= block.len) return error.HpackInvalid;
    const max: usize = (@as(usize, 1) << prefix_bits) - 1;
    var value: usize = block[pos.*] & max;
    pos.* += 1;
    if (value < max) return value;
    var shift: u6 = 0;
    while (true) {
        if (pos.* >= block.len) return error.HpackInvalid;
        const b = block[pos.*];
        pos.* += 1;
        // Integers are never larger than a header block
        if (shift > 28) return error.HpackInvalid;
        value += @as(usize, b & 127) << @intCast(shift);
        if (value > MAX_HEADER_BYTES * 16) return error.HpackInvalid;
        if (b & 128 == 0) return value;
        shift += 7;
    }
}

pub const BlockIterator = struct {
    decoder: *Decoder,
    block: []const u8,
    pos: usize = 0,
    /// Dynamic table size updates are only allowed before the first field.
    seen_field: bool = false,
    /// The bytes of the names and values so far (the limit of MAX_HEADER_BYTES).
    total: usize = 0,

    fn decodeString(self: *BlockIterator) DecodeError!Decoder.Str {
        const d = self.decoder;
        if (self.pos >= self.block.len) return error.HpackInvalid;
        const huff = self.block[self.pos] & 0x80 != 0;
        const len = try decodeInt(self.block, &self.pos, 7);
        if (len > self.block.len - self.pos) return error.HpackInvalid;
        const raw = self.block[self.pos..][0..len];
        self.pos += len;
        if (!huff) return .{ .raw = raw };
        const start = d.scratch.items.len;
        try huffman.decode(raw, &d.scratch, gpa);
        return .{ .scratch = .{ .start = start, .len = d.scratch.items.len - start } };
    }

    /// The next header field of the block, null at the end. An error means that the block is invalid, and the
    /// connection cannot be used any more (the dynamic table may be out of sync).
    pub fn next(self: *BlockIterator) DecodeError!?Header {
        const d = self.decoder;
        d.scratch.clearRetainingCapacity();
        while (true) {
            if (self.pos >= self.block.len) return null;
            const b = self.block[self.pos];

            if (b & 0x80 != 0) {
                // Indexed header field
                const index = try decodeInt(self.block, &self.pos, 7);
                const h = try self.lookup(index);
                self.seen_field = true;
                return try self.account(h);
            }
            if (b & 0xe0 == 0x20) {
                // Dynamic table size update
                if (self.seen_field) return error.HpackInvalid;
                const size = try decodeInt(self.block, &self.pos, 5);
                if (size > d.max_size) return error.HpackInvalid;
                d.limit = size;
                d.evictTo(size);
                continue;
            }

            // Literal header field: with incremental indexing (prefix 6 bits), without indexing and never indexed
            // (prefix 4 bits)
            const indexing = b & 0xc0 == 0x40;
            const name_index = try decodeInt(self.block, &self.pos, if (indexing) 6 else 4);
            var name: Decoder.Str = undefined;
            if (name_index == 0) {
                name = try self.decodeString();
            } else {
                name = .{ .raw = (try self.lookup(name_index)).name };
            }
            const value = try self.decodeString();
            const h: Header = .{ .name = d.resolve(name), .value = d.resolve(value) };
            if (indexing) try d.insert(h.name, h.value);
            self.seen_field = true;
            return try self.account(h);
        }
    }

    fn lookup(self: *BlockIterator, index: usize) DecodeError!Header {
        if (index == 0) return error.HpackInvalid;
        if (index <= static_table.len) {
            const e = static_table[index - 1];
            return .{ .name = e.name, .value = e.value };
        }
        const di = index - static_table.len - 1;
        if (di >= self.decoder.entries.items.len) return error.HpackInvalid;
        const e = self.decoder.entries.items[di];
        return .{ .name = e.name(), .value = e.value() };
    }

    fn account(self: *BlockIterator, h: Header) DecodeError!Header {
        self.total += h.name.len + h.value.len;
        if (self.total > MAX_HEADER_BYTES) return error.HpackInvalid;
        return h;
    }
};

// ---------------------------------------------------------------------------------------------------------------
// Tests: the examples of RFC 7541, appendix C

const testing = std.testing;

const Expected = struct { []const u8, []const u8 };

fn expectBlock(d: *Decoder, block: []const u8, expected: []const Expected) !void {
    var it = d.decode(block);
    for (expected) |e| {
        const h = (try it.next()) orelse return error.TestUnexpectedResult;
        try testing.expectEqualStrings(e[0], h.name);
        try testing.expectEqualStrings(e[1], h.value);
    }
    try testing.expectEqual(@as(?Header, null), try it.next());
}

fn expectTable(d: *const Decoder, size: usize, entries: []const Expected) !void {
    try testing.expectEqual(size, d.size);
    try testing.expectEqual(entries.len, d.entries.items.len);
    for (entries, d.entries.items) |e, got| {
        try testing.expectEqualStrings(e[0], got.name());
        try testing.expectEqualStrings(e[1], got.value());
    }
}

test "hpack: literal field with indexing (C.2.1)" {
    var d = Decoder.init(4096);
    defer d.deinit();
    const block = [_]u8{ 0x40, 0x0a, 'c', 'u', 's', 't', 'o', 'm', '-', 'k', 'e', 'y', 0x0d, 'c', 'u', 's', 't', 'o', 'm', '-', 'h', 'e', 'a', 'd', 'e', 'r' };
    try expectBlock(&d, &block, &.{.{ "custom-key", "custom-header" }});
    try expectTable(&d, 55, &.{.{ "custom-key", "custom-header" }});
}

test "hpack: literal field without indexing (C.2.2)" {
    var d = Decoder.init(4096);
    defer d.deinit();
    const block = [_]u8{ 0x04, 0x0c, '/', 's', 'a', 'm', 'p', 'l', 'e', '/', 'p', 'a', 't', 'h' };
    try expectBlock(&d, &block, &.{.{ ":path", "/sample/path" }});
    try expectTable(&d, 0, &.{});
}

test "hpack: literal field never indexed (C.2.3)" {
    var d = Decoder.init(4096);
    defer d.deinit();
    const block = [_]u8{ 0x10, 0x08, 'p', 'a', 's', 's', 'w', 'o', 'r', 'd', 0x06, 's', 'e', 'c', 'r', 'e', 't' };
    try expectBlock(&d, &block, &.{.{ "password", "secret" }});
    try expectTable(&d, 0, &.{});
}

test "hpack: indexed field (C.2.4)" {
    var d = Decoder.init(4096);
    defer d.deinit();
    try expectBlock(&d, &.{0x82}, &.{.{ ":method", "GET" }});
}

test "hpack: request examples without Huffman coding (C.3)" {
    var d = Decoder.init(4096);
    defer d.deinit();
    const www: Expected = .{ ":authority", "www.example.com" };
    try expectBlock(&d, &.{ 0x82, 0x86, 0x84, 0x41, 0x0f, 'w', 'w', 'w', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm' }, &.{
        .{ ":method", "GET" }, .{ ":scheme", "http" }, .{ ":path", "/" }, www,
    });
    try expectTable(&d, 57, &.{www});

    try expectBlock(&d, &.{ 0x82, 0x86, 0x84, 0xbe, 0x58, 0x08, 'n', 'o', '-', 'c', 'a', 'c', 'h', 'e' }, &.{
        .{ ":method", "GET" }, .{ ":scheme", "http" }, .{ ":path", "/" }, www, .{ "cache-control", "no-cache" },
    });
    try expectTable(&d, 110, &.{ .{ "cache-control", "no-cache" }, www });

    try expectBlock(&d, &.{
        0x82, 0x87, 0x85, 0xbf, 0x40, 0x0a, 'c', 'u', 's', 't', 'o', 'm', '-', 'k', 'e', 'y',
        0x0c, 'c', 'u', 's', 't', 'o', 'm', '-', 'v', 'a', 'l', 'u', 'e',
    }, &.{
        .{ ":method", "GET" },       .{ ":scheme", "https" }, .{ ":path", "/index.html" }, www,
        .{ "custom-key", "custom-value" },
    });
    try expectTable(&d, 164, &.{ .{ "custom-key", "custom-value" }, .{ "cache-control", "no-cache" }, www });
}

test "hpack: request examples with Huffman coding (C.4)" {
    var d = Decoder.init(4096);
    defer d.deinit();
    const www: Expected = .{ ":authority", "www.example.com" };
    try expectBlock(&d, &.{ 0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff }, &.{
        .{ ":method", "GET" }, .{ ":scheme", "http" }, .{ ":path", "/" }, www,
    });
    try expectBlock(&d, &.{ 0x82, 0x86, 0x84, 0xbe, 0x58, 0x86, 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf }, &.{
        .{ ":method", "GET" }, .{ ":scheme", "http" }, .{ ":path", "/" }, www, .{ "cache-control", "no-cache" },
    });
    try expectBlock(&d, &.{
        0x82, 0x87, 0x85, 0xbf, 0x40, 0x88, 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f,
        0x89, 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf,
    }, &.{
        .{ ":method", "GET" },       .{ ":scheme", "https" }, .{ ":path", "/index.html" }, www,
        .{ "custom-key", "custom-value" },
    });
    try expectTable(&d, 164, &.{ .{ "custom-key", "custom-value" }, .{ "cache-control", "no-cache" }, www });
}

test "hpack: response examples with eviction (C.5)" {
    var d = Decoder.init(256);
    defer d.deinit();
    const location: Expected = .{ "location", "https://www.example.com" };
    const date1: Expected = .{ "date", "Mon, 21 Oct 2013 20:13:21 GMT" };
    const private: Expected = .{ "cache-control", "private" };
    try expectBlock(&d, &.{
        0x48, 0x03, '3', '0', '2', 0x58, 0x07, 'p', 'r', 'i', 'v', 'a', 't', 'e', 0x61, 0x1d,
        'M', 'o', 'n', ',', ' ', '2', '1', ' ', 'O', 'c', 't', ' ', '2', '0', '1', '3', ' ', '2', '0', ':', '1', '3', ':', '2', '1', ' ', 'G', 'M', 'T',
        0x6e, 0x17, 'h', 't', 't', 'p', 's', ':', '/', '/', 'w', 'w', 'w', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm',
    }, &.{ .{ ":status", "302" }, private, date1, location });
    try expectTable(&d, 222, &.{ location, date1, private, .{ ":status", "302" } });

    // The second response replaces ":status: 302" (the oldest entry is evicted)
    try expectBlock(&d, &.{ 0x48, 0x03, '3', '0', '7', 0xc1, 0xc0, 0xbf }, &.{ .{ ":status", "307" }, private, date1, location });
    try expectTable(&d, 222, &.{ .{ ":status", "307" }, location, date1, private });
}

test "hpack: the encoder's output is decoded" {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try encodeHeader(&out, ":method", "POST");
    try encodeHeader(&out, ":path", "/proto.control_plane.v1.SegmentLookupService/Segments");
    try encodeHeader(&out, "te", "trailers");
    try encodeHeader(&out, "content-type", "application/grpc+proto");
    // A long value needs a multi-byte length
    var long: [300]u8 = undefined;
    @memset(&long, 'x');
    try encodeHeader(&out, "x-long", &long);
    // indexed with the value of the static table
    try testing.expectEqual(@as(u8, 0x83), out.items[0]);

    var d = Decoder.init(4096);
    defer d.deinit();
    var it = d.decode(out.items);
    var h = (try it.next()).?;
    try testing.expectEqualStrings(":method", h.name);
    try testing.expectEqualStrings("POST", h.value);
    h = (try it.next()).?;
    try testing.expectEqualStrings(":path", h.name);
    try testing.expectEqualStrings("/proto.control_plane.v1.SegmentLookupService/Segments", h.value);
    h = (try it.next()).?;
    try testing.expectEqualStrings("te", h.name);
    try testing.expectEqualStrings("trailers", h.value);
    h = (try it.next()).?;
    try testing.expectEqualStrings("content-type", h.name);
    try testing.expectEqualStrings("application/grpc+proto", h.value);
    h = (try it.next()).?;
    try testing.expectEqualStrings("x-long", h.name);
    try testing.expectEqualSlices(u8, &long, h.value);
    try testing.expectEqual(@as(?Header, null), try it.next());
}

test "hpack: integers" {
    // RFC 7541, appendix C.1: 10 with a 5 bit prefix, 1337 with a 5 bit prefix, 42 at an octet boundary
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try encodeInt(&out, 0, 5, 10);
    try testing.expectEqualSlices(u8, &.{0x0a}, out.items);
    out.clearRetainingCapacity();
    try encodeInt(&out, 0, 5, 1337);
    try testing.expectEqualSlices(u8, &.{ 0x1f, 0x9a, 0x0a }, out.items);
    var pos: usize = 0;
    try testing.expectEqual(@as(usize, 1337), try decodeInt(out.items, &pos, 5));
    try testing.expectEqual(@as(usize, 3), pos);
    out.clearRetainingCapacity();
    try encodeInt(&out, 0, 8, 42);
    try testing.expectEqualSlices(u8, &.{0x2a}, out.items);
}

test "hpack: invalid blocks" {
    var d = Decoder.init(4096);
    defer d.deinit();
    // index 0
    var it = d.decode(&.{0x80});
    try testing.expectError(error.HpackInvalid, it.next());
    // an index that is not in the table
    it = d.decode(&.{0xff, 0x40});
    try testing.expectError(error.HpackInvalid, it.next());
    // a string that is longer than the block
    it = d.decode(&.{ 0x00, 0x05, 'a', 'b' });
    try testing.expectError(error.HpackInvalid, it.next());
    // an integer that does not end
    it = d.decode(&.{ 0x7f, 0xff, 0xff });
    try testing.expectError(error.HpackInvalid, it.next());
    // a table size update larger than the allowed size
    it = d.decode(&.{ 0x3f, 0xe2, 0x1f });
    try testing.expectError(error.HpackInvalid, it.next());
    // a table size update after a header field
    it = d.decode(&.{ 0x82, 0x20 });
    _ = try it.next();
    try testing.expectError(error.HpackInvalid, it.next());
    // Huffman data with wrong padding
    it = d.decode(&.{ 0x00, 0x81, 0x00, 0x00 });
    try testing.expectError(error.HuffmanInvalid, it.next());
}

test "hpack: a table size update shrinks the table" {
    var d = Decoder.init(4096);
    defer d.deinit();
    _ = d.decode(&.{}); // nothing
    var it = d.decode(&.{ 0x40, 0x01, 'a', 0x01, 'b' });
    _ = try it.next();
    try expectTable(&d, 34, &.{.{ "a", "b" }});
    // size update to 0 (001 00000), then an indexed field
    it = d.decode(&.{ 0x20, 0x82 });
    _ = try it.next();
    try expectTable(&d, 0, &.{});
    // an entry larger than the table is not added, and the table stays empty
    it = d.decode(&.{ 0x40, 0x01, 'a', 0x01, 'b' });
    _ = try it.next();
    try expectTable(&d, 0, &.{});
}

test "hpack: the static table matches the RFC" {
    try testing.expectEqual(@as(usize, 61), static_table.len);
    try testing.expectEqualStrings(":authority", static_table[0].name);
    try testing.expectEqualStrings("gzip, deflate", static_table[15].value);
    try testing.expectEqualStrings("www-authenticate", static_table[60].name);
}
