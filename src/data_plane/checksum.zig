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

//! The checksum of a SCION upper-layer message, such as a UDP datagram or an SCMP message (csnet:
//! lib/data_plane/checksum.c): the internet checksum (RFC 1071) over a pseudo-header of the SCION header and the
//! message, see https://docs.scion.org/en/latest/protocols/scion-header.html#pseudo-header-for-upper-layer-checksum
//!
//! The message can be added in parts of any length, for example the vectors of a message that is sent.

const std = @import("std");
const sys = @import("../sys.zig");
const packet_mod = @import("packet.zig");
const Packet = packet_mod.Packet;
const IA_BYTES = @import("../ia.zig").IA_BYTES;

pub const Checksum = struct {
    /// The sum of the 16-bit words, not folded yet.
    sum: u64 = 0,
    /// Whether an odd number of bytes was added, so the next byte is the low byte of a word.
    odd: bool = false,

    /// Starts the checksum of an upper-layer message of a packet with the pseudo-header: the ISD-ASes and host
    /// addresses of the packet, the length of the message and its protocol.
    pub fn init(packet: *const Packet, upper_layer_len: u32, protocol: u8) Checksum {
        var checksum: Checksum = .{};

        var ias: [2 * IA_BYTES]u8 = undefined;
        std.mem.writeInt(u64, ias[0..IA_BYTES], packet.dst_ia.raw(), .big);
        std.mem.writeInt(u64, ias[IA_BYTES..], packet.src_ia.raw(), .big);
        checksum.add(&ias);

        // Host addresses are 4, 8, 12 or 16 bytes long, so the words stay aligned
        checksum.add(packet.dst_addr[0..packet_mod.addrTypeLen(packet.dst_addr_type)]);
        checksum.add(packet.src_addr[0..packet_mod.addrTypeLen(packet.src_addr_type)]);

        checksum.sum += (upper_layer_len >> 16) + (upper_layer_len & 0xffff) + protocol;
        return checksum;
    }

    /// Adds a part of the message to the checksum.
    pub fn add(self: *Checksum, buf: []const u8) void {
        // The sum does not depend on the byte order (RFC 1071, section 2), so the words are added in the byte order
        // of the host, 8 bytes at a time, and the folded sum is converted once. Four independent sums of 8 bytes, which
        // keep their carries, let the processor add in parallel. A carry out of 64 bits is worth 1, as 2^64 = 1 modulo
        // 2^16 - 1.
        var sums: [4]u64 = @splat(0);
        var carries: [4]u64 = @splat(0);
        var i: usize = 0;
        while (i + 32 <= buf.len) : (i += 32) {
            inline for (&sums, &carries, 0..) |*s, *c, k| {
                const words = std.mem.readInt(u64, buf[i + 8 * k ..][0..8], .native);
                s.* +%= words;
                c.* += @intFromBool(s.* < words);
            }
        }

        var sum: u64 = 0;
        for (sums, carries) |s, c| sum += (s & 0xffffffff) + (s >> 32) + c;
        while (i + 8 <= buf.len) : (i += 8) {
            const words = std.mem.readInt(u64, buf[i..][0..8], .native);
            sum += (words & 0xffffffff) + (words >> 32);
        }
        while (i + 2 <= buf.len) : (i += 2) {
            sum += std.mem.readInt(u16, buf[i..][0..2], .native);
        }
        if (i < buf.len) {
            // The last byte is the first byte of a word that is padded with 0
            sum += std.mem.readInt(u16, &.{ buf[i], 0 }, .native);
        }

        const part = std.mem.bigToNative(u16, fold(sum));
        // After an odd number of bytes, the bytes of this part are the second bytes of the words where they were the
        // first, which swaps the bytes of its sum
        self.sum += if (self.odd) @byteSwap(part) else part;
        self.odd = self.odd != (buf.len % 2 == 1);
    }

    /// Adds the first `len` bytes of the vectors to the checksum, or all of them if they are shorter.
    pub fn addIov(self: *Checksum, iov: []const sys.iovec_const, len: usize) void {
        var left = len;
        for (iov) |v| {
            if (left == 0) break;
            const part_len = @min(v.len, left);
            self.add(v.base[0..part_len]);
            left -= part_len;
        }
    }

    /// The checksum of the message, to be stored in it. Added over a message that contains its checksum, the result
    /// is 0 if the checksum is correct.
    pub fn finish(self: *const Checksum) u16 {
        return ~fold(self.sum);
    }
};

fn fold(sum_in: u64) u16 {
    var sum = sum_in;
    while (sum > 0xffff) sum = (sum >> 16) + (sum & 0xffff);
    return @intCast(sum);
}

// The packets were serialized by the slayers package of the Go implementation of SCION (v0.14.0), with checksums,
// from 2-ff00:0:222 to 1-ff00:0:110 over an empty path.

// UDP from 198.51.100.7:40000 to 192.0.2.1:30041 with the data "hello", checksum 0xbcf4
const udp_ipv4_packet = [_]u8{
    0x00, 0x00, 0x00, 0x01, 0x11, 0x09, 0x00, 0x0d,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00,
    0x00, 0x00, 0x01, 0x10, 0x00, 0x02, 0xff, 0x00,
    0x00, 0x00, 0x02, 0x22, 0xc0, 0x00, 0x02, 0x01,
    0xc6, 0x33, 0x64, 0x07, 0x9c, 0x40, 0x75, 0x59,
    0x00, 0x0d, 0xbc, 0xf4, 0x68, 0x65, 0x6c, 0x6c,
    0x6f,
};

// UDP from [2001:db8::2]:40000 to [2001:db8::1]:30041 with the data "hello", checksum 0x4dbc
const udp_ipv6_packet = [_]u8{
    0x00, 0x00, 0x00, 0x01, 0x11, 0x0f, 0x00, 0x0d,
    0x00, 0x33, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00,
    0x00, 0x00, 0x01, 0x10, 0x00, 0x02, 0xff, 0x00,
    0x00, 0x00, 0x02, 0x22, 0x20, 0x01, 0x0d, 0xb8,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01, 0x20, 0x01, 0x0d, 0xb8,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x02, 0x9c, 0x40, 0x75, 0x59,
    0x00, 0x0d, 0x4d, 0xbc, 0x68, 0x65, 0x6c, 0x6c,
    0x6f,
};

// SCMP echo request from 198.51.100.7 to 192.0.2.1, identifier 0x1234, sequence number 7 and the data "abc", checksum
// 0xbb18
const scmp_echo_packet = [_]u8{
    0x00, 0x00, 0x00, 0x01, 0xca, 0x09, 0x00, 0x0b,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00,
    0x00, 0x00, 0x01, 0x10, 0x00, 0x02, 0xff, 0x00,
    0x00, 0x00, 0x02, 0x22, 0xc0, 0x00, 0x02, 0x01,
    0xc6, 0x33, 0x64, 0x07, 0x80, 0x00, 0xbb, 0x18,
    0x12, 0x34, 0x00, 0x07, 0x61, 0x62, 0x63,
};

const UDP_CHECKSUM_OFFSET = 6;
const SCMP_CHECKSUM_OFFSET = 2;

/// Computes the checksum of the message of a packet with its checksum field set to 0, as a sender does.
fn expectChecksum(buf: []const u8, checksum_offset: usize, expected: u16) !void {
    const packet = try Packet.deserialize(buf);
    try std.testing.expectEqual(buf.len, packet.len());

    var message: [std.math.maxInt(u8)]u8 = undefined;
    try std.testing.expect(packet.payload_len <= message.len);
    @memcpy(message[0..packet.payload_len], packet.payload);
    std.mem.writeInt(u16, message[checksum_offset..][0..2], 0, .big);

    var checksum = Checksum.init(&packet, packet.payload_len, packet.next_hdr);
    checksum.add(message[0..packet.payload_len]);
    try std.testing.expectEqual(expected, checksum.finish());
}

/// Adds the message of a packet with its checksum to the checksum, as a receiver does.
fn verify(buf: []const u8) !u16 {
    const packet = try Packet.deserialize(buf);
    var checksum = Checksum.init(&packet, packet.payload_len, packet.next_hdr);
    checksum.add(packet.payload);
    return checksum.finish();
}

test "checksum_udp_ipv4" {
    try expectChecksum(&udp_ipv4_packet, UDP_CHECKSUM_OFFSET, 0xbcf4);
}

test "checksum_udp_ipv6" {
    try expectChecksum(&udp_ipv6_packet, UDP_CHECKSUM_OFFSET, 0x4dbc);
}

test "checksum_scmp" {
    try expectChecksum(&scmp_echo_packet, SCMP_CHECKSUM_OFFSET, 0xbb18);
}

test "checksum_verifies_correct_messages" {
    try std.testing.expectEqual(0, try verify(&udp_ipv4_packet));
    try std.testing.expectEqual(0, try verify(&udp_ipv6_packet));
    try std.testing.expectEqual(0, try verify(&scmp_echo_packet));
}

// The checksum covers the pseudo-header, so a change of an address is detected as well as a change of the message.
test "checksum_detects_changes" {
    const offsets = [_]usize{
        12, // destination ISD-AS
        20, // source ISD-AS
        28, // destination host
        32, // source host
        36, // UDP source port
        udp_ipv4_packet.len - 1, // last byte of the data
    };
    for (offsets) |offset| {
        var buf = udp_ipv4_packet;
        buf[offset] ^= 0x01;
        try std.testing.expect(try verify(&buf) != 0);
    }
}

// Parts of odd lengths continue the words where the part before them ended.
test "checksum_in_parts" {
    const packet = try Packet.deserialize(&udp_ipv6_packet);
    const message = packet.payload.ptr;
    const iov = [_]sys.iovec_const{
        .{ .base = message, .len = 1 },
        .{ .base = message + 1, .len = 0 },
        .{ .base = message + 1, .len = 4 },
        .{ .base = message + 5, .len = 3 },
        .{ .base = message + 8, .len = 5 },
    };

    var checksum = Checksum.init(&packet, packet.payload_len, packet.next_hdr);
    checksum.addIov(&iov, packet.payload_len);
    try std.testing.expectEqual(0, checksum.finish());
}

// Only the first len bytes of the vectors are added.
test "checksum_iov_stops_at_length" {
    const packet = try Packet.deserialize(&udp_ipv4_packet);
    var message: [32]u8 = @splat(0xff);
    @memcpy(message[0..packet.payload_len], packet.payload);
    const iov = [_]sys.iovec_const{.{ .base = &message, .len = message.len }};

    var checksum = Checksum.init(&packet, packet.payload_len, packet.next_hdr);
    checksum.addIov(&iov, packet.payload_len);
    try std.testing.expectEqual(0, checksum.finish());
}

// The sum of 32 bytes at a time with their carries is the sum of the 16-bit words, also for long parts of 0xff bytes,
// which carry the most, and at any offset.
test "checksum_of_long_parts" {
    var random: [300]u8 = undefined;
    var x: u32 = 1;
    for (&random) |*b| {
        x = x *% 1103515245 +% 12345;
        b.* = @truncate(x >> 16);
    }
    const ones: [300]u8 = @splat(0xff);
    for ([_][]const u8{ &random, &ones }) |data| {
        for ([_]usize{ 0, 1, 7 }) |start| {
            for (start..data.len + 1) |end| {
                const part = data[start..end];
                var sum: u64 = 0;
                for (0..part.len) |j| sum += if (j % 2 == 0) @as(u64, part[j]) << 8 else part[j];
                var checksum: Checksum = .{};
                checksum.add(part);
                try std.testing.expectEqual(~fold(sum), checksum.finish());
            }
        }
    }
}
