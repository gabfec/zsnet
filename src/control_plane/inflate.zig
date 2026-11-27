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

//! gzip and zlib inflate for compressed gRPC messages and for the bootstrapper's HTTP responses (std.compress.flate if
//! it is small enough, otherwise a small inflate of our own). Internal to NET.

const std = @import("std");
const sys = @import("../sys.zig");

const gpa = sys.allocator;

/// The data is not valid gzip or DEFLATE, or the output would be too large, or memory ran out.
pub const InflateError = error{ InflateInvalid, OutOfMemory };

/// The largest output of an inflate: a message of the control service or a topology is far smaller.
const MAX_OUTPUT = 16 * 1024 * 1024;

const Bits = struct {
    data: []const u8,
    pos: usize = 0,
    bit: u32 = 0,
    nbits: u5 = 0,

    fn need(self: *Bits, n: u5) InflateError!void {
        while (self.nbits < n) {
            if (self.pos >= self.data.len) return error.InflateInvalid;
            self.bit |= @as(u32, self.data[self.pos]) << self.nbits;
            self.pos += 1;
            self.nbits += 8;
        }
    }

    fn get(self: *Bits, n: u5) InflateError!u32 {
        if (n == 0) return 0;
        try self.need(n);
        const v = self.bit & ((@as(u32, 1) << n) - 1);
        self.bit >>= n;
        self.nbits -= n;
        return v;
    }
};

/// A canonical Huffman code (RFC 1951, section 3.2.2), decoded bit by bit as in zlib's `puff`.
const Huffman = struct {
    counts: [16]u16 = @splat(0),
    symbols: [288]u16 = @splat(0),

    fn init(lengths: []const u8) Huffman {
        var h: Huffman = .{};
        for (lengths) |l| h.counts[l] += 1;
        h.counts[0] = 0;
        var offs: [16]u16 = undefined;
        offs[0] = 0;
        offs[1] = 0;
        for (2..16) |i| offs[i] = offs[i - 1] + h.counts[i - 1];
        for (lengths, 0..) |l, sym| {
            if (l != 0) {
                h.symbols[offs[l]] = @intCast(sym);
                offs[l] += 1;
            }
        }
        return h;
    }

    fn decode(self: *const Huffman, bits: *Bits) InflateError!u16 {
        var code: i32 = 0;
        var first: i32 = 0;
        var index: i32 = 0;
        for (1..16) |len| {
            code |= @intCast(try bits.get(1));
            const count: i32 = self.counts[len];
            if (code - count < first) return self.symbols[@intCast(index + (code - first))];
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        return error.InflateInvalid;
    }
};

const len_base = [29]u16{ 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 };
const len_extra = [29]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
const dist_base = [30]u16{ 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577 };
const dist_extra = [30]u8{ 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };

fn codes(bits: *Bits, out: *std.ArrayList(u8), lit: *const Huffman, dist: *const Huffman) InflateError!void {
    while (true) {
        const sym = try lit.decode(bits);
        if (sym < 256) {
            if (out.items.len >= MAX_OUTPUT) return error.InflateInvalid;
            try out.append(gpa, @intCast(sym));
        } else if (sym == 256) {
            return;
        } else {
            const s = sym - 257;
            if (s >= 29) return error.InflateInvalid;
            const len = @as(usize, len_base[s]) + try bits.get(@intCast(len_extra[s]));
            const d = try dist.decode(bits);
            if (d >= 30) return error.InflateInvalid;
            const distance = @as(usize, dist_base[d]) + try bits.get(@intCast(dist_extra[d]));
            if (distance > out.items.len) return error.InflateInvalid;
            if (out.items.len + len > MAX_OUTPUT) return error.InflateInvalid;
            try out.ensureUnusedCapacity(gpa, len);
            // The source and the destination may overlap, copy byte by byte
            for (0..len) |_| out.appendAssumeCapacity(out.items[out.items.len - distance]);
        }
    }
}

/// Inflates raw DEFLATE data (RFC 1951) and appends the result to `out`.
pub fn inflate(data: []const u8, out: *std.ArrayList(u8)) InflateError!void {
    var bits: Bits = .{ .data = data };
    while (true) {
        const last = try bits.get(1);
        switch (try bits.get(2)) {
            0 => {
                // A stored block starts at a byte boundary
                bits.bit = 0;
                bits.nbits = 0;
                if (data.len - bits.pos < 4 or bits.pos > data.len) return error.InflateInvalid;
                const len = std.mem.readInt(u16, data[bits.pos..][0..2], .little);
                const nlen = std.mem.readInt(u16, data[bits.pos + 2 ..][0..2], .little);
                if (nlen != ~len) return error.InflateInvalid;
                bits.pos += 4;
                if (data.len - bits.pos < len) return error.InflateInvalid;
                if (out.items.len + len > MAX_OUTPUT) return error.InflateInvalid;
                try out.appendSlice(gpa, data[bits.pos..][0..len]);
                bits.pos += len;
            },
            1 => {
                var l: [288]u8 = undefined;
                @memset(l[0..144], 8);
                @memset(l[144..256], 9);
                @memset(l[256..280], 7);
                @memset(l[280..288], 8);
                const lit = Huffman.init(&l);
                var dl: [30]u8 = undefined;
                @memset(&dl, 5);
                const dist = Huffman.init(&dl);
                try codes(&bits, out, &lit, &dist);
            },
            2 => {
                const nlen = try bits.get(5) + 257;
                const ndist = try bits.get(5) + 1;
                const ncode = try bits.get(4) + 4;
                if (nlen > 286 or ndist > 30) return error.InflateInvalid;
                const order = [19]u8{ 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };
                var lengths: [320]u8 = @splat(0);
                for (order[0..ncode]) |o| lengths[o] = @intCast(try bits.get(3));
                const lencode = Huffman.init(lengths[0..19]);
                lengths = @splat(0);
                var i: usize = 0;
                while (i < nlen + ndist) {
                    const sym = try lencode.decode(&bits);
                    if (sym < 16) {
                        lengths[i] = @intCast(sym);
                        i += 1;
                        continue;
                    }
                    var prev: u8 = 0;
                    var rep: usize = undefined;
                    switch (sym) {
                        16 => {
                            if (i == 0) return error.InflateInvalid;
                            prev = lengths[i - 1];
                            rep = 3 + try bits.get(2);
                        },
                        17 => rep = 3 + try bits.get(3),
                        else => rep = 11 + try bits.get(7),
                    }
                    if (i + rep > nlen + ndist) return error.InflateInvalid;
                    @memset(lengths[i..][0..rep], prev);
                    i += rep;
                }
                const lit = Huffman.init(lengths[0..nlen]);
                const dist = Huffman.init(lengths[nlen..][0..ndist]);
                try codes(&bits, out, &lit, &dist);
            },
            else => return error.InflateInvalid,
        }
        if (last == 1) return;
    }
}

/// Inflates a gzip file (RFC 1952): the header is skipped, the checksum is not verified. The result is allocated with
/// `sys.allocator`.
pub fn gunzip(data: []const u8) InflateError![]u8 {
    if (data.len < 18 or data[0] != 0x1f or data[1] != 0x8b or data[2] != 8) return error.InflateInvalid;
    const flags = data[3];
    var pos: usize = 10;
    if (flags & 0x04 != 0) {
        if (pos + 2 > data.len) return error.InflateInvalid;
        pos += 2 + (@as(usize, data[pos]) | (@as(usize, data[pos + 1]) << 8));
    }
    // The name and the comment end with a zero byte
    inline for (.{ 0x08, 0x10 }) |flag| {
        if (flags & flag != 0) {
            while (true) {
                if (pos >= data.len) return error.InflateInvalid;
                pos += 1;
                if (data[pos - 1] == 0) break;
            }
        }
    }
    if (flags & 0x02 != 0) pos += 2;
    if (pos > data.len - 8) return error.InflateInvalid;

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try inflate(data[pos .. data.len - 8], &out);
    return out.toOwnedSlice(gpa);
}

const testing = std.testing;

const text = "mtu service hop entry segment as control segment scion path hop as control field entry path mtu control segment control field service scion field scion path scion mtu mtu as scion scion segment segment control control scion scion service hop control entry control scion control field service segment hop field scion scion service path hop service mtu mtu segment mtu hop path service hop service as hop scion as as scion segment service segment hop field segment entry field hop field mtu segment as segment scion mtu control path control as hop entry hop entry service as path mtu hop service segment field path control hop entry mtu hop scion hop service entry path service hop service scion path scion service as scion segment path mtu entry field segment control mtu hop service as field scion segment segment as hop control scion mtu scion field path scion field hop scion segment field service scion as mtu scion entry as as hop as service service as field scion path field entry scion as hop scion path as service entry entry entry hop path hop mtu segment service hop entry service as service service hop scion mtu segment as entry service hop service as service entry hop hop service hop field hop scion as hop hop entry scion entry scion control hop as service path field scion mtu mtu entry field service mtu entry service segment control scion mtu as mtu scion control scion segment as control scion segment scion path hop scion as control entry segment field as hop field mtu path mtu control control hop segment hop field service field path entry hop segment entry mtu service path service entry entry hop mtu service hop scion field field mtu entry hop as scion scion mtu field mtu as control scion mtu path hop segment field path hop mtu mtu entry scion hop mtu field field field control as service as field field scion mtu mtu service service as service field segment hop service as service scion as segment path mtu as control service segment scion field segment as entry entry service control as segment control as service scion service service as mtu as entry mtu path segment scion service service entry hop mtu service entry segment as hop hop mtu scion segment segment service entry as path entry control segment field field mtu mtu as field as field control service";

const dynamic_gz = [_]u8{
    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff, 0x75, 0x56, 0xed, 0x6e, 0xc3, 0x20,
    0x0c, 0x7c, 0x15, 0x5e, 0xad, 0xea, 0xb2, 0x35, 0x52, 0xd3, 0x54, 0x4d, 0x3a, 0x69, 0x6f, 0x3f,
    0xc0, 0x5f, 0x77, 0x86, 0xfe, 0x58, 0x45, 0xc0, 0x9c, 0xcf, 0xf6, 0xd9, 0x6c, 0x3b, 0xdf, 0xe5,
    0x58, 0x5e, 0xbf, 0xeb, 0x75, 0x29, 0xb7, 0xfd, 0x59, 0x96, 0xc7, 0xf9, 0xfa, 0xab, 0x3b, 0x3f,
    0x5b, 0x5d, 0x95, 0xcb, 0x51, 0xae, 0x7b, 0xdd, 0xd9, 0xef, 0xbe, 0x75, 0x5c, 0xd7, 0xfd, 0x51,
    0x9e, 0x97, 0xf3, 0xd6, 0xed, 0xc1, 0xe2, 0x7b, 0x5d, 0xee, 0x5f, 0x0a, 0xd0, 0xcf, 0xb7, 0x8a,
    0x9d, 0xaf, 0xb3, 0xb1, 0x79, 0x16, 0x50, 0xdd, 0x0b, 0x07, 0xb2, 0x6c, 0x30, 0xed, 0xaf, 0xba,
    0x92, 0x0d, 0xfd, 0x35, 0x42, 0x09, 0xd9, 0x3d, 0x92, 0x6d, 0x44, 0x68, 0xe7, 0x42, 0x94, 0xad,
    0x3f, 0xb0, 0x53, 0x0f, 0xed, 0x36, 0x72, 0x64, 0x6c, 0x4f, 0x89, 0x6d, 0x18, 0x6f, 0xbb, 0xde,
    0xd6, 0xed, 0x5c, 0x42, 0x03, 0x46, 0xb6, 0xae, 0x01, 0xf6, 0xcf, 0x0e, 0x5b, 0x3f, 0x22, 0x60,
    0x0f, 0xf5, 0x23, 0x21, 0xdd, 0x91, 0xa0, 0x64, 0x2f, 0x4e, 0x91, 0x45, 0x03, 0xa5, 0x52, 0x62,
    0x95, 0x3a, 0x35, 0xfb, 0x50, 0x3a, 0x02, 0x89, 0xda, 0x70, 0xb6, 0x5e, 0x65, 0x8c, 0xc2, 0xd0,
    0xc5, 0x35, 0x21, 0x06, 0x88, 0x5f, 0xea, 0x14, 0xf0, 0x3a, 0xe8, 0x67, 0x96, 0xa3, 0x41, 0x1d,
    0x40, 0x87, 0x93, 0xe5, 0xe4, 0x30, 0x27, 0x59, 0x2c, 0x99, 0x7c, 0x45, 0xa1, 0x0a, 0x27, 0x8d,
    0x69, 0x4a, 0x58, 0x34, 0x3d, 0xbb, 0x20, 0x60, 0x20, 0x17, 0x85, 0x60, 0xbc, 0x99, 0xfa, 0x2b,
    0x76, 0x20, 0x09, 0x67, 0xd1, 0x80, 0xb6, 0x59, 0xe4, 0x77, 0x4a, 0xb5, 0x7b, 0xc5, 0x16, 0x74,
    0xd4, 0x70, 0xdf, 0x6d, 0x00, 0x4a, 0x0c, 0xf1, 0xd7, 0xf5, 0xd9, 0x16, 0x28, 0x9b, 0xd9, 0x8c,
    0x88, 0xc4, 0x27, 0x6a, 0xe1, 0x31, 0x29, 0x8f, 0x6f, 0xa6, 0xc4, 0x33, 0xab, 0x76, 0x88, 0x06,
    0xa1, 0x66, 0xea, 0x11, 0x33, 0xc3, 0x98, 0x71, 0x8d, 0xd2, 0x03, 0x1f, 0x90, 0x2d, 0x1e, 0x32,
    0x2c, 0x96, 0x68, 0x64, 0x66, 0x9e, 0x65, 0x14, 0x18, 0x54, 0xc5, 0x34, 0x8a, 0x26, 0x43, 0x95,
    0x55, 0xc6, 0xa3, 0xd5, 0x63, 0xe4, 0x89, 0xc5, 0x1a, 0xd2, 0x14, 0x44, 0x9f, 0x0f, 0x93, 0x17,
    0x33, 0x30, 0x1b, 0x1c, 0x12, 0x11, 0x48, 0x37, 0xf2, 0xcf, 0x53, 0x65, 0x83, 0xa7, 0x82, 0xfa,
    0x33, 0x0b, 0x68, 0x4b, 0x6f, 0x0a, 0xf6, 0x42, 0x10, 0x0d, 0xfb, 0x34, 0xd8, 0xdb, 0x61, 0x98,
    0x0d, 0xd9, 0xf2, 0x20, 0x91, 0x21, 0xd0, 0x37, 0x06, 0x50, 0x35, 0x1f, 0x32, 0x01, 0x8d, 0xbf,
    0x30, 0xf0, 0x86, 0xe6, 0x9a, 0x69, 0x64, 0xd2, 0x89, 0x9c, 0x46, 0x4c, 0xf3, 0xac, 0x4d, 0xac,
    0xb0, 0xc3, 0xa8, 0xa2, 0xf7, 0x96, 0xa5, 0x46, 0x4f, 0x64, 0xee, 0x28, 0x56, 0x27, 0xc5, 0xc3,
    0x42, 0x1d, 0x58, 0x4c, 0x62, 0x51, 0x22, 0x51, 0x74, 0x2d, 0x36, 0xf2, 0xc8, 0xd7, 0xe6, 0xc5,
    0x1f, 0xfe, 0x99, 0xb0, 0x6e, 0x8d, 0x16, 0xc9, 0x13, 0x96, 0xaf, 0xda, 0x1b, 0x93, 0xde, 0x6a,
    0x2a, 0x7a, 0x48, 0x45, 0x89, 0x7b, 0x63, 0x70, 0x75, 0x15, 0xf9, 0x1f, 0x02, 0x29, 0xa4, 0x10,
    0xf1, 0x08, 0x00, 0x00,
};

const dynamic_raw = [_]u8{
    0x75, 0x56, 0xed, 0x6e, 0xc3, 0x20, 0x0c, 0x7c, 0x15, 0x5e, 0xad, 0xea, 0xb2, 0x35, 0x52, 0xd3,
    0x54, 0x4d, 0x3a, 0x69, 0x6f, 0x3f, 0xc0, 0x5f, 0x77, 0x86, 0xfe, 0x58, 0x45, 0xc0, 0x9c, 0xcf,
    0xf6, 0xd9, 0x6c, 0x3b, 0xdf, 0xe5, 0x58, 0x5e, 0xbf, 0xeb, 0x75, 0x29, 0xb7, 0xfd, 0x59, 0x96,
    0xc7, 0xf9, 0xfa, 0xab, 0x3b, 0x3f, 0x5b, 0x5d, 0x95, 0xcb, 0x51, 0xae, 0x7b, 0xdd, 0xd9, 0xef,
    0xbe, 0x75, 0x5c, 0xd7, 0xfd, 0x51, 0x9e, 0x97, 0xf3, 0xd6, 0xed, 0xc1, 0xe2, 0x7b, 0x5d, 0xee,
    0x5f, 0x0a, 0xd0, 0xcf, 0xb7, 0x8a, 0x9d, 0xaf, 0xb3, 0xb1, 0x79, 0x16, 0x50, 0xdd, 0x0b, 0x07,
    0xb2, 0x6c, 0x30, 0xed, 0xaf, 0xba, 0x92, 0x0d, 0xfd, 0x35, 0x42, 0x09, 0xd9, 0x3d, 0x92, 0x6d,
    0x44, 0x68, 0xe7, 0x42, 0x94, 0xad, 0x3f, 0xb0, 0x53, 0x0f, 0xed, 0x36, 0x72, 0x64, 0x6c, 0x4f,
    0x89, 0x6d, 0x18, 0x6f, 0xbb, 0xde, 0xd6, 0xed, 0x5c, 0x42, 0x03, 0x46, 0xb6, 0xae, 0x01, 0xf6,
    0xcf, 0x0e, 0x5b, 0x3f, 0x22, 0x60, 0x0f, 0xf5, 0x23, 0x21, 0xdd, 0x91, 0xa0, 0x64, 0x2f, 0x4e,
    0x91, 0x45, 0x03, 0xa5, 0x52, 0x62, 0x95, 0x3a, 0x35, 0xfb, 0x50, 0x3a, 0x02, 0x89, 0xda, 0x70,
    0xb6, 0x5e, 0x65, 0x8c, 0xc2, 0xd0, 0xc5, 0x35, 0x21, 0x06, 0x88, 0x5f, 0xea, 0x14, 0xf0, 0x3a,
    0xe8, 0x67, 0x96, 0xa3, 0x41, 0x1d, 0x40, 0x87, 0x93, 0xe5, 0xe4, 0x30, 0x27, 0x59, 0x2c, 0x99,
    0x7c, 0x45, 0xa1, 0x0a, 0x27, 0x8d, 0x69, 0x4a, 0x58, 0x34, 0x3d, 0xbb, 0x20, 0x60, 0x20, 0x17,
    0x85, 0x60, 0xbc, 0x99, 0xfa, 0x2b, 0x76, 0x20, 0x09, 0x67, 0xd1, 0x80, 0xb6, 0x59, 0xe4, 0x77,
    0x4a, 0xb5, 0x7b, 0xc5, 0x16, 0x74, 0xd4, 0x70, 0xdf, 0x6d, 0x00, 0x4a, 0x0c, 0xf1, 0xd7, 0xf5,
    0xd9, 0x16, 0x28, 0x9b, 0xd9, 0x8c, 0x88, 0xc4, 0x27, 0x6a, 0xe1, 0x31, 0x29, 0x8f, 0x6f, 0xa6,
    0xc4, 0x33, 0xab, 0x76, 0x88, 0x06, 0xa1, 0x66, 0xea, 0x11, 0x33, 0xc3, 0x98, 0x71, 0x8d, 0xd2,
    0x03, 0x1f, 0x90, 0x2d, 0x1e, 0x32, 0x2c, 0x96, 0x68, 0x64, 0x66, 0x9e, 0x65, 0x14, 0x18, 0x54,
    0xc5, 0x34, 0x8a, 0x26, 0x43, 0x95, 0x55, 0xc6, 0xa3, 0xd5, 0x63, 0xe4, 0x89, 0xc5, 0x1a, 0xd2,
    0x14, 0x44, 0x9f, 0x0f, 0x93, 0x17, 0x33, 0x30, 0x1b, 0x1c, 0x12, 0x11, 0x48, 0x37, 0xf2, 0xcf,
    0x53, 0x65, 0x83, 0xa7, 0x82, 0xfa, 0x33, 0x0b, 0x68, 0x4b, 0x6f, 0x0a, 0xf6, 0x42, 0x10, 0x0d,
    0xfb, 0x34, 0xd8, 0xdb, 0x61, 0x98, 0x0d, 0xd9, 0xf2, 0x20, 0x91, 0x21, 0xd0, 0x37, 0x06, 0x50,
    0x35, 0x1f, 0x32, 0x01, 0x8d, 0xbf, 0x30, 0xf0, 0x86, 0xe6, 0x9a, 0x69, 0x64, 0xd2, 0x89, 0x9c,
    0x46, 0x4c, 0xf3, 0xac, 0x4d, 0xac, 0xb0, 0xc3, 0xa8, 0xa2, 0xf7, 0x96, 0xa5, 0x46, 0x4f, 0x64,
    0xee, 0x28, 0x56, 0x27, 0xc5, 0xc3, 0x42, 0x1d, 0x58, 0x4c, 0x62, 0x51, 0x22, 0x51, 0x74, 0x2d,
    0x36, 0xf2, 0xc8, 0xd7, 0xe6, 0xc5, 0x1f, 0xfe, 0x99, 0xb0, 0x6e, 0x8d, 0x16, 0xc9, 0x13, 0x96,
    0xaf, 0xda, 0x1b, 0x93, 0xde, 0x6a, 0x2a, 0x7a, 0x48, 0x45, 0x89, 0x7b, 0x63, 0x70, 0x75, 0x15,
    0xf9, 0x1f,
};

const fixed_raw = [_]u8{
    0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8, 0x40, 0x27, 0x01,
};

const stored_raw = [_]u8{
    0x01, 0x0c, 0x00, 0xf3, 0xff, 0x73, 0x74, 0x6f, 0x72, 0x65, 0x64, 0x20, 0x64, 0x61, 0x74, 0x61,
    0x21,
};

fn expectInflated(data: []const u8, expected: []const u8) !void {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try inflate(data, &out);
    try testing.expectEqualStrings(expected, out.items);
}

test "inflate: a stored block" {
    try expectInflated(&stored_raw, "stored data!");
}

test "inflate: a block with the fixed Huffman code" {
    try expectInflated(&fixed_raw, "hello hello hello hello");
}

test "inflate: a block with a dynamic Huffman code" {
    try expectInflated(&dynamic_raw, text);
}

test "inflate: gzip" {
    const out = try gunzip(&dynamic_gz);
    defer gpa.free(out);
    try testing.expectEqualStrings(text, out);

    // gzip of "hello hello hello hello", made with `gzip -9 -n`
    const hello = [_]u8{
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8,
        0x40, 0x27, 0x01, 0xe3, 0x51, 0x3d, 0x8d, 0x17, 0x00, 0x00, 0x00,
    };
    const out2 = try gunzip(&hello);
    defer gpa.free(out2);
    try testing.expectEqualStrings("hello hello hello hello", out2);
}

test "inflate: gzip headers with a name and extra fields are skipped" {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(gpa);
    // flags: extra field (4), name (8), comment (16), header checksum (2)
    try buf.appendSlice(gpa, &.{ 0x1f, 0x8b, 8, 0x1e, 0, 0, 0, 0, 0, 3 });
    try buf.appendSlice(gpa, &.{ 3, 0, 'a', 'b', 'c' });
    try buf.appendSlice(gpa, "name\x00");
    try buf.appendSlice(gpa, "comment\x00");
    try buf.appendSlice(gpa, &.{ 0, 0 });
    try buf.appendSlice(gpa, &stored_raw);
    try buf.appendSlice(gpa, &.{ 0, 0, 0, 0, 12, 0, 0, 0 });
    const out = try gunzip(buf.items);
    defer gpa.free(out);
    try testing.expectEqualStrings("stored data!", out);
}

test "inflate: invalid data" {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    // not gzip
    try testing.expectError(error.InflateInvalid, gunzip(&.{ 1, 2, 3 }));
    try testing.expectError(error.InflateInvalid, gunzip("this is not gzip data at all"));
    // a gzip header without data
    try testing.expectError(error.InflateInvalid, gunzip(&.{ 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0 }));
    // the block type 3
    try testing.expectError(error.InflateInvalid, inflate(&.{0x07}, &out));
    // a stored block with a wrong complement of the length
    try testing.expectError(error.InflateInvalid, inflate(&.{ 0x01, 0x01, 0x00, 0x00, 0x00, 'x' }, &out));
    // a stored block that is longer than the data
    try testing.expectError(error.InflateInvalid, inflate(&.{ 0x01, 0x05, 0x00, 0xfa, 0xff, 'x' }, &out));
    // a truncated block
    try testing.expectError(error.InflateInvalid, inflate(dynamic_raw[0 .. dynamic_raw.len / 2], &out));
    // (the output of the failed calls above must not count)
    out.clearRetainingCapacity();
    // a distance before the start of the output (fixed code: literal 'a', then a match with distance 2)
    try testing.expectError(error.InflateInvalid, inflate(&.{ 0x4b, 0x04, 0x42, 0x00 }, &out));
}
