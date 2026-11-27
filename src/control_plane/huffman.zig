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

//! The HPACK Huffman code (RFC 7541, appendix B), decoding only (the encoder never compresses). Internal to NET.
//! The table can be taken from the h2 crate (src/hpack/huffman/table.rs) or from nghttp2 (nghttp2_hd_huffman_data.c).

const std = @import("std");
/// The decoder found something that is not valid Huffman data, or ran out of memory.
pub const DecodeError = error{ HuffmanInvalid, OutOfMemory };

/// The number of symbols: the 256 byte values and the end-of-string symbol.
const SYMBOLS = 257;
const EOS = 256;
const MAX_CODE_LEN = 30;

/// The code lengths of the symbols (RFC 7541, appendix B). The code is canonical: the codes of one length are
/// consecutive in the order of the symbols and a code is the previous one plus one, shifted to the next length, so
/// the lengths are all that the decoder needs.
const code_lens = [SYMBOLS]u8{
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
    28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
    6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
    5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
    13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
    6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
    20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
    24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
    22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
    21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
    19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
    20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
    26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
    30,
};

const Tables = struct {
    /// The number of codes of each length.
    counts: [MAX_CODE_LEN + 1]u16,
    /// The symbols ordered by (length, value).
    symbols: [SYMBOLS]u16,
};

const tables: Tables = blk: {
    @setEvalBranchQuota(100_000);
    var counts: [MAX_CODE_LEN + 1]u16 = @splat(0);
    for (code_lens) |l| counts[l] += 1;
    var offsets: [MAX_CODE_LEN + 2]u16 = undefined;
    offsets[1] = 0;
    for (1..MAX_CODE_LEN + 1) |l| offsets[l + 1] = offsets[l] + counts[l];
    var symbols: [SYMBOLS]u16 = undefined;
    for (code_lens, 0..) |l, sym| {
        symbols[offsets[l]] = @intCast(sym);
        offsets[l] += 1;
    }
    break :blk .{ .counts = counts, .symbols = symbols };
};

/// Decodes Huffman coded data and appends the bytes to `out`. The padding at the end must be the most significant
/// bits of the end-of-string symbol (at most 7 bits, all ones), and that symbol itself must not occur.
pub fn decode(src: []const u8, out: *std.ArrayList(u8), gpa: std.mem.Allocator) DecodeError!void {
    var code: i32 = 0;
    var first: i32 = 0;
    var index: i32 = 0;
    var len: u32 = 0;
    for (src) |byte| {
        var bit: u4 = 8;
        while (bit > 0) {
            bit -= 1;
            code |= (byte >> @as(u3, @intCast(bit))) & 1;
            len += 1;
            if (len > MAX_CODE_LEN) return error.HuffmanInvalid;
            const count: i32 = tables.counts[len];
            if (code - count < first) {
                const sym = tables.symbols[@intCast(index + (code - first))];
                if (sym == EOS) return error.HuffmanInvalid;
                try out.append(gpa, @intCast(sym));
                code = 0;
                first = 0;
                index = 0;
                len = 0;
            } else {
                index += count;
                first = (first + count) << 1;
                code <<= 1;
            }
        }
    }
    // What is left over is padding: at most 7 bits, all ones
    if (len > 7) return error.HuffmanInvalid;
    if (len > 0 and (code >> 1) != (@as(i32, 1) << @intCast(len)) - 1) return error.HuffmanInvalid;
}

/// The code of a symbol, for the tests (the encoder of the library does not compress).
fn codeOf(sym: usize) struct { code: u32, len: u8 } {
    var code: u32 = 0;
    var prev: u8 = 0;
    var l: u8 = 1;
    while (l <= MAX_CODE_LEN) : (l += 1) {
        var s: usize = 0;
        while (s < SYMBOLS) : (s += 1) {
            if (code_lens[s] != l) continue;
            if (prev != l) {
                code <<= @intCast(l - prev);
                prev = l;
            }
            if (s == sym) return .{ .code = code, .len = l };
            code += 1;
        }
    }
    unreachable;
}

/// Encodes `src` with the Huffman code (the library does not compress, the tests of the HTTP/2 client and its fake
/// server do).
pub fn encode(src: []const u8, out: *std.ArrayList(u8), gpa: std.mem.Allocator) error{OutOfMemory}!void {
    var acc: u64 = 0;
    var bits: u6 = 0;
    for (src) |b| {
        const c = codeOf(b);
        acc = (acc << @intCast(c.len)) | c.code;
        bits += @intCast(c.len);
        while (bits >= 8) {
            bits -= 8;
            try out.append(gpa, @intCast((acc >> bits) & 0xff));
        }
    }
    if (bits > 0) {
        const pad: u6 = 8 - bits;
        try out.append(gpa, @intCast(((acc << pad) | ((@as(u64, 1) << pad) - 1)) & 0xff));
    }
}

fn expectDecoded(encoded: []const u8, expected: []const u8) !void {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(std.testing.allocator);
    try decode(encoded, &out, std.testing.allocator);
    try std.testing.expectEqualStrings(expected, out.items);
}

test "huffman: the examples of RFC 7541 appendix C.4" {
    try expectDecoded(&.{ 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff }, "www.example.com");
    try expectDecoded(&.{ 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf }, "no-cache");
    try expectDecoded(&.{ 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f }, "custom-key");
    try expectDecoded(&.{ 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf }, "custom-value");
    try expectDecoded(&.{}, "");
}

test "huffman: every byte value round trips" {
    var all: [256]u8 = undefined;
    for (&all, 0..) |*b, i| b.* = @intCast(i);
    var enc: std.ArrayList(u8) = .empty;
    defer enc.deinit(std.testing.allocator);
    try encode(&all, &enc, std.testing.allocator);
    try expectDecoded(enc.items, &all);
}

test "huffman: the table is the canonical code of the RFC" {
    // a few codes of the appendix: '0' = 00000, 'a' = 00011, ' ' = 010100, '/' = 011000, EOS = 30 ones
    try std.testing.expectEqual(@as(u32, 0b00000), codeOf('0').code);
    try std.testing.expectEqual(@as(u32, 0b00011), codeOf('a').code);
    try std.testing.expectEqual(@as(u32, 0b010100), codeOf(' ').code);
    try std.testing.expectEqual(@as(u32, 0b011000), codeOf('/').code);
    try std.testing.expectEqual(@as(u32, 0x3fffffff), codeOf(EOS).code);
    try std.testing.expectEqual(@as(u8, 30), codeOf(EOS).len);
}

test "huffman: invalid padding and EOS are rejected" {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(std.testing.allocator);
    // '0' (00000) followed by zero padding instead of ones
    try std.testing.expectError(error.HuffmanInvalid, decode(&.{0x00}, &out, std.testing.allocator));
    // more than 7 bits of padding (a whole byte of ones after complete symbols)
    try std.testing.expectError(error.HuffmanInvalid, decode(&.{ 0xff, 0xff }, &out, std.testing.allocator));
    // the EOS symbol (30 ones) in the data
    try std.testing.expectError(error.HuffmanInvalid, decode(&.{ 0xff, 0xff, 0xff, 0xff }, &out, std.testing.allocator));
}
