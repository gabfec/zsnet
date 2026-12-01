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

//! SCION packets: the common header, the address header and the path (csnet: lib/data_plane/packet.c).

const std = @import("std");
const Error = @import("../error.zig").Error;
const Ia = @import("../ia.zig").Ia;
const PathType = @import("path.zig").PathType;
const IA_BYTES = @import("../ia.zig").IA_BYTES;


pub const LINE_LEN = 4;
pub const CMN_HDR_LEN = 12;
/// The largest header: the header length is a byte counting lines of 4 bytes.
pub const MAX_HDR_LEN = 255 * LINE_LEN;

pub const ADDR_TYPE_T4IP: u8 = 0;
pub const ADDR_TYPE_T16IP: u8 = 3;

/// The length in bytes of an address of the address type (4 or 16; 0 for an unknown type).
pub fn addrTypeLen(addr_type: u8) usize {
    return LINE_LEN * (1 + @as(usize, addr_type & 0x3));
}

/// The header of a SCION packet. `path_hdr` and `payload` are not owned: deserializing points them into the buffer
/// that the packet was deserialized from; serializing writes only the common and the address header, the path header
/// and the payload are sent from where they are (the vectors of sendmsg), so nothing is copied.
pub const Packet = struct {
    version: u8 = 0,
    traffic_class: u8 = 0,
    flow_id: u32 = 0,
    next_hdr: u8 = 0,
    payload_len: u16 = 0,
    path_type: u8 = 0,
    dst_addr_type: u8 = ADDR_TYPE_T4IP,
    src_addr_type: u8 = ADDR_TYPE_T4IP,
    dst_ia: Ia = Ia.fromRaw(0),
    src_ia: Ia = Ia.fromRaw(0),
    /// The raw address in network byte order, the first `addrTypeLen(dst_addr_type)` bytes are used.
    dst_addr: [16]u8 = @splat(0),
    src_addr: [16]u8 = @splat(0),
    /// The path header, empty for an empty path. Serializing only uses its length.
    path_hdr: []const u8 = &.{},
    /// Deserializing: the payload as far as it is in the buffer (from the end of the header to the end of the
    /// buffer, which may be shorter or longer than `payload_len`). Serializing does not use it.
    payload: []const u8 = &.{},

    /// The length of the address header in bytes.
    pub fn addrHdrLen(self: *const Packet) usize {
        return 2 * IA_BYTES + addrTypeLen(self.dst_addr_type) + addrTypeLen(self.src_addr_type);
    }

    pub fn pathHdrLen(self: *const Packet) usize {
        return self.path_hdr.len;
    }

    /// The length of the whole header, with the path.
    pub fn hdrLen(self: *const Packet) usize {
        return CMN_HDR_LEN + self.addrHdrLen() + self.pathHdrLen();
    }

    /// The length of the whole packet, header and payload.
    pub fn len(self: *const Packet) usize {
        return self.hdrLen() + self.payload_len;
    }

    /// Writes the common and the address header into `buf` (`MAX_HDR_LEN` bytes are enough), without the path header
    /// and the payload that follow them; the header length field includes the path. Returns the number of bytes
    /// written. `error.BufTooSmall`, `error.MaxHdrLenExceeded`.
    pub fn serialize(self: *const Packet, buf: []u8) Error!usize {
        const total_hdr_len = self.hdrLen();
        const cmn_addr_hdr_len = CMN_HDR_LEN + self.addrHdrLen();
        if (total_hdr_len > MAX_HDR_LEN) return error.MaxHdrLenExceeded;
        // The header must be a multiple of the line length.
        std.debug.assert(total_hdr_len % LINE_LEN == 0);
        if (cmn_addr_hdr_len > buf.len) return error.BufTooSmall;

        const first_line: u32 = (@as(u32, self.version) << 28) | (@as(u32, self.traffic_class) << 20) | (self.flow_id & 0xfffff);
        std.mem.writeInt(u32, buf[0..4], first_line, .big);
        buf[4] = self.next_hdr;
        // The length of the SCION header in multiples of 4 bytes
        buf[5] = @intCast(total_hdr_len / LINE_LEN);
        std.mem.writeInt(u16, buf[6..8], self.payload_len, .big);
        buf[8] = self.path_type;
        buf[9] = (self.dst_addr_type << 4) | (self.src_addr_type & 0xf);
        std.mem.writeInt(u16, buf[10..12], 0, .big);

        var offset: usize = CMN_HDR_LEN;
        std.mem.writeInt(u64, buf[offset..][0..IA_BYTES], self.dst_ia.raw(), .big);
        offset += IA_BYTES;
        std.mem.writeInt(u64, buf[offset..][0..IA_BYTES], self.src_ia.raw(), .big);
        offset += IA_BYTES;

        const dst_addr_bytes = addrTypeLen(self.dst_addr_type);
        @memcpy(buf[offset..][0..dst_addr_bytes], self.dst_addr[0..dst_addr_bytes]);
        offset += dst_addr_bytes;

        const src_addr_bytes = addrTypeLen(self.src_addr_type);
        @memcpy(buf[offset..][0..src_addr_bytes], self.src_addr[0..src_addr_bytes]);
        offset += src_addr_bytes;
        return offset;
    }

    /// Reads the header of a packet, without copying: the path header and the payload point into `buf`. The buffer
    /// only needs to hold the header, the payload may continue elsewhere. `error.NotEnoughData`,
    /// `error.PacketFieldInvalid` (also for a version other than 0), `error.BufTooSmall` as in csnet.
    pub fn deserialize(buf: []const u8) Error!Packet {
        if (buf.len < CMN_HDR_LEN) return error.NotEnoughData;

        var pkt: Packet = .{};
        const first_line = std.mem.readInt(u32, buf[0..4], .big);
        pkt.version = @intCast((first_line >> 28) & 0xff);
        // Only version 0 of the SCION header is defined
        if (pkt.version != 0) return error.PacketFieldInvalid;
        pkt.traffic_class = @intCast((first_line >> 20) & 0xff);
        pkt.flow_id = first_line & 0xfffff;
        pkt.next_hdr = buf[4];
        pkt.payload_len = std.mem.readInt(u16, buf[6..8], .big);
        pkt.path_type = buf[8];
        pkt.dst_addr_type = (buf[9] >> 4) & 0xf;
        pkt.src_addr_type = buf[9] & 0xf;

        const dst_addr_len = addrTypeLen(pkt.dst_addr_type);
        const src_addr_len = addrTypeLen(pkt.src_addr_type);
        const addr_hdr_len = pkt.addrHdrLen();
        const addr_buf = buf[CMN_HDR_LEN..];
        if (addr_buf.len < addr_hdr_len) return error.BufTooSmall;

        pkt.dst_ia = Ia.fromRaw(std.mem.readInt(u64, addr_buf[0..8], .big));
        pkt.src_ia = Ia.fromRaw(std.mem.readInt(u64, addr_buf[8..16], .big));
        var offset: usize = 2 * IA_BYTES;
        @memcpy(pkt.dst_addr[0..dst_addr_len], addr_buf[offset..][0..dst_addr_len]);
        offset += dst_addr_len;
        @memcpy(pkt.src_addr[0..src_addr_len], addr_buf[offset..][0..src_addr_len]);

        const current_offset: usize = CMN_HDR_LEN + addr_hdr_len;
        const hdr_bytes = @as(usize, buf[5]) * LINE_LEN;
        // The header length is invalid
        if (current_offset > hdr_bytes) return error.PacketFieldInvalid;
        const path_hdr_len = hdr_bytes - current_offset;

        // An empty path has no path header
        if (pkt.path_type == @intFromEnum(PathType.empty) and path_hdr_len != 0) return error.PacketFieldInvalid;
        // Part of the path is missing
        if (current_offset + path_hdr_len > buf.len) return error.NotEnoughData;

        pkt.path_hdr = buf[current_offset..][0..path_hdr_len];
        pkt.payload = buf[current_offset + path_hdr_len ..];
        return pkt;
    }
};

const PROTO_UDP = 17;

// Path from AS 221 to AS 121 in the test topology
const raw_path_221_121 = [_]u8{
    0x00, 0x00, 0x20, 0x82, 0x00, 0x00, 0x36, 0x72, 0x67, 0x37, 0x5e, 0xfc, 0x00, 0x00, 0x6d, 0x1d,
    0x67, 0x37, 0x5e, 0xb3, 0x01, 0x00, 0xf9, 0x5f, 0x67, 0x37, 0x5e, 0xae, 0x00, 0x3f, 0x00, 0x02,
    0x00, 0x00, 0x87, 0x2d, 0x92, 0x63, 0xd1, 0x97, 0x00, 0x3f, 0x00, 0x00, 0x01, 0xf4, 0xae, 0xe2,
    0x32, 0xfe, 0xe4, 0xdf, 0x00, 0x3f, 0x01, 0xf6, 0x00, 0x00, 0x31, 0x76, 0xc2, 0x99, 0x18, 0xf2,
    0x00, 0x3f, 0x00, 0x00, 0x00, 0x03, 0xe1, 0x00, 0x16, 0xdf, 0xd5, 0x4b, 0x00, 0x3f, 0x00, 0x00,
    0x00, 0x04, 0x25, 0x66, 0x37, 0x02, 0x8d, 0xda, 0x00, 0x3f, 0x00, 0x03, 0x00, 0x00, 0x2c, 0xad,
    0xf3, 0x51, 0xb8, 0xbd,
};

test "serialize_scion_packet" {
    var packet: Packet = .{};
    packet.flow_id = 1;
    packet.next_hdr = PROTO_UDP;
    packet.path_type = @intFromEnum(PathType.scion);
    packet.dst_ia = Ia.fromRaw(0x1ff0000000121);
    packet.src_ia = Ia.fromRaw(0x2ff0000000221);
    packet.dst_addr[0..4].* = .{ 127, 0, 0, 102 };
    packet.src_addr[0..4].* = .{ 127, 0, 0, 189 };
    packet.path_hdr = &raw_path_221_121;
    // The UDP packet: ports 31000, length 11, checksum 0, "abc"
    const payload = [_]u8{ 0x79, 0x18, 0x79, 0x18, 0x00, 0x0b, 0x00, 0x00, 0x61, 0x62, 0x63 };
    packet.payload_len = payload.len;

    var buf: [MAX_HDR_LEN]u8 = undefined;
    const n = try packet.serialize(&buf);

    const expected = [_]u8{
        0x00, 0x00, 0x00, 0x01, 0x11, 0x22, 0x00, 0x0b, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00,
        0x00, 0x00, 0x01, 0x21, 0x00, 0x02, 0xff, 0x00, 0x00, 0x00, 0x02, 0x21, 0x7f, 0x00, 0x00, 0x66,
        0x7f, 0x00, 0x00, 0xbd,
    } ++ raw_path_221_121 ++ payload;
    // The path and the payload are not serialized, they follow the headers
    try std.testing.expectEqual(expected.len, n + packet.pathHdrLen() + packet.payload_len);
    try std.testing.expectEqual(packet.len(), expected.len);
    try std.testing.expectEqualSlices(u8, expected[0..n], buf[0..n]);
}

test "deserialize_scion_packet" {
    // Path from AS 221 to AS 121 in the test topology
    const buf = [_]u8{
        0x00, 0x00, 0x00, 0x01, 0x11, 0x22, 0x00, 0x0b, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00,
        0x00, 0x00, 0x01, 0x21, 0x00, 0x02, 0xff, 0x00, 0x00, 0x00, 0x02, 0x21, 0x7f, 0x00, 0x00, 0x66,
        0x7f, 0x00, 0x00, 0xbd, 0x85, 0x00, 0x20, 0x82, 0x00, 0x00, 0x98, 0x90, 0x67, 0x37, 0x5e, 0xfc,
        0x00, 0x00, 0x8c, 0x1d, 0x67, 0x37, 0x5e, 0xb3, 0x01, 0x00, 0xdc, 0x39, 0x67, 0x37, 0x5e, 0xae,
        0x00, 0x3f, 0x00, 0x02, 0x00, 0x00, 0x87, 0x2d, 0x92, 0x63, 0xd1, 0x97, 0x00, 0x3f, 0x00, 0x00,
        0x01, 0xf4, 0xae, 0xe2, 0x32, 0xfe, 0xe4, 0xdf, 0x00, 0x3f, 0x01, 0xf6, 0x00, 0x00, 0x31, 0x76,
        0xc2, 0x99, 0x18, 0xf2, 0x00, 0x3f, 0x00, 0x00, 0x00, 0x03, 0xe1, 0x00, 0x16, 0xdf, 0xd5, 0x4b,
        0x00, 0x3f, 0x00, 0x00, 0x00, 0x04, 0x25, 0x66, 0x37, 0x02, 0x8d, 0xda, 0x00, 0x3f, 0x00, 0x03,
        0x00, 0x00, 0x2c, 0xad, 0xf3, 0x51, 0xb8, 0xbd, 0x79, 0x18, 0x79, 0x18, 0x00, 0x0b, 0x48, 0xda,
        0x61, 0x62, 0x63,
    };
    const path_buf = [_]u8{
        0x85, 0x00, 0x20, 0x82, 0x00, 0x00, 0x98, 0x90, 0x67, 0x37, 0x5e, 0xfc, 0x00, 0x00, 0x8c, 0x1d,
        0x67, 0x37, 0x5e, 0xb3, 0x01, 0x00, 0xdc, 0x39, 0x67, 0x37, 0x5e, 0xae, 0x00, 0x3f, 0x00, 0x02,
        0x00, 0x00, 0x87, 0x2d, 0x92, 0x63, 0xd1, 0x97, 0x00, 0x3f, 0x00, 0x00, 0x01, 0xf4, 0xae, 0xe2,
        0x32, 0xfe, 0xe4, 0xdf, 0x00, 0x3f, 0x01, 0xf6, 0x00, 0x00, 0x31, 0x76, 0xc2, 0x99, 0x18, 0xf2,
        0x00, 0x3f, 0x00, 0x00, 0x00, 0x03, 0xe1, 0x00, 0x16, 0xdf, 0xd5, 0x4b, 0x00, 0x3f, 0x00, 0x00,
        0x00, 0x04, 0x25, 0x66, 0x37, 0x02, 0x8d, 0xda, 0x00, 0x3f, 0x00, 0x03, 0x00, 0x00, 0x2c, 0xad,
        0xf3, 0x51, 0xb8, 0xbd,
    };
    const udp_buf = [_]u8{ 0x79, 0x18, 0x79, 0x18, 0x00, 0x0b, 0x48, 0xda };

    const packet = try Packet.deserialize(&buf);

    try std.testing.expectEqual(@as(u8, 0), packet.version);
    try std.testing.expectEqual(@as(u8, 0), packet.traffic_class);
    try std.testing.expectEqual(@as(u32, 1), packet.flow_id);
    try std.testing.expectEqual(@as(u8, PROTO_UDP), packet.next_hdr);
    try std.testing.expectEqual(@as(u16, 11), packet.payload_len);
    try std.testing.expectEqual(@as(u8, @intFromEnum(PathType.scion)), packet.path_type);
    try std.testing.expectEqual(ADDR_TYPE_T4IP, packet.dst_addr_type);
    try std.testing.expectEqual(ADDR_TYPE_T4IP, packet.src_addr_type);
    try std.testing.expectEqual(Ia.fromRaw(0x1ff0000000121), packet.dst_ia);
    try std.testing.expectEqual(Ia.fromRaw(0x2ff0000000221), packet.src_ia);
    try std.testing.expectEqual(@as(usize, 4), addrTypeLen(packet.dst_addr_type));
    try std.testing.expectEqualSlices(u8, &.{ 0x7f, 0x00, 0x00, 0x66 }, packet.dst_addr[0..4]);
    try std.testing.expectEqual(@as(usize, 4), addrTypeLen(packet.src_addr_type));
    try std.testing.expectEqualSlices(u8, &.{ 0x7f, 0x00, 0x00, 0xbd }, packet.src_addr[0..4]);
    try std.testing.expectEqual(@as(usize, path_buf.len), packet.path_hdr.len);
    try std.testing.expectEqualSlices(u8, &path_buf, packet.path_hdr);
    try std.testing.expectEqualSlices(u8, &udp_buf, packet.payload[0..udp_buf.len]);
    try std.testing.expectEqual(@as(usize, buf.len), packet.len());

    // The packet points into the buffer, it copies nothing
    try std.testing.expectEqual(@as([*]const u8, &buf) + CMN_HDR_LEN + packet.addrHdrLen(), packet.path_hdr.ptr);
    try std.testing.expectEqual(@as([*]const u8, &buf) + buf.len - packet.payload_len, packet.payload.ptr);
}

// A SCION packet with an empty path, IPv4 addresses and a 3 byte payload "abc".
const empty_path_packet = [_]u8{
    0x00, 0x00, 0x00, 0x01, 0x11, 0x09, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0xff, 0x00, 0x00, 0x00, 0x01, 0x21, 0x00, 0x02, 0xff, 0x00, 0x00, 0x00, 0x02, 0x21,
    0x7f, 0x00, 0x00, 0x66, 0x7f, 0x00, 0x00, 0xbd, 0x61, 0x62, 0x63,
};

const EMPTY_PATH_HDR_LEN = 36;

fn emptyPathPacket() Packet {
    var packet: Packet = .{};
    packet.flow_id = 1;
    packet.next_hdr = PROTO_UDP;
    packet.path_type = @intFromEnum(PathType.empty);
    packet.dst_ia = Ia.fromRaw(0x1ff0000000121);
    packet.src_ia = Ia.fromRaw(0x2ff0000000221);
    packet.dst_addr[0..4].* = empty_path_packet[28..32].*;
    packet.src_addr[0..4].* = empty_path_packet[32..36].*;
    packet.payload_len = 3;
    return packet;
}

test "packet_addr_type_len" {
    try std.testing.expectEqual(@as(usize, 4), addrTypeLen(0));
    try std.testing.expectEqual(@as(usize, 8), addrTypeLen(1));
    try std.testing.expectEqual(@as(usize, 12), addrTypeLen(2));
    try std.testing.expectEqual(@as(usize, 16), addrTypeLen(3));
}

test "serialize_scion_packet_empty_path" {
    const packet = emptyPathPacket();
    var buf: [empty_path_packet.len]u8 = undefined;
    const n = try packet.serialize(&buf);
    try std.testing.expectEqual(@as(usize, EMPTY_PATH_HDR_LEN), n);
    try std.testing.expectEqualSlices(u8, empty_path_packet[0..EMPTY_PATH_HDR_LEN], buf[0..n]);
}

test "serialize_scion_packet_buffer_too_small" {
    const packet = emptyPathPacket();
    var buf: [EMPTY_PATH_HDR_LEN - 1]u8 = undefined;
    try std.testing.expectError(error.BufTooSmall, packet.serialize(&buf));
}

test "serialize_scion_packet_header_too_large" {
    var packet = emptyPathPacket();
    // 12 + 24 + 1000 bytes exceeds the largest header the hdr_len field can express.
    const raw: [1000]u8 = @splat(0);
    packet.path_hdr = &raw;
    packet.path_type = @intFromEnum(PathType.scion);
    var buf: [empty_path_packet.len]u8 = undefined;
    try std.testing.expectError(error.MaxHdrLenExceeded, packet.serialize(&buf));
}

test "deserialize_scion_packet_empty_path" {
    const packet = try Packet.deserialize(&empty_path_packet);
    try std.testing.expectEqual(@as(u32, 1), packet.flow_id);
    try std.testing.expectEqual(@as(u8, PROTO_UDP), packet.next_hdr);
    try std.testing.expectEqual(@as(u8, @intFromEnum(PathType.empty)), packet.path_type);
    try std.testing.expectEqual(Ia.fromRaw(0x1ff0000000121), packet.dst_ia);
    try std.testing.expectEqual(Ia.fromRaw(0x2ff0000000221), packet.src_ia);
    try std.testing.expectEqual(@as(usize, 0), packet.path_hdr.len);
    try std.testing.expectEqual(@as(u16, 3), packet.payload_len);
    try std.testing.expectEqualStrings("abc", packet.payload);
}

fn expectDeserializeFails(buf: []const u8, expected: Error) !void {
    try std.testing.expectError(expected, Packet.deserialize(buf));
}

test "deserialize_scion_packet_shorter_than_common_header" {
    try expectDeserializeFails(empty_path_packet[0 .. CMN_HDR_LEN - 1], error.NotEnoughData);
}

test "deserialize_scion_packet_truncated_address_header" {
    try expectDeserializeFails(empty_path_packet[0 .. CMN_HDR_LEN + 15], error.BufTooSmall);
}

test "deserialize_scion_packet_hdr_len_shorter_than_headers" {
    var buf = empty_path_packet;
    buf[5] = (EMPTY_PATH_HDR_LEN - 4) / 4;
    try expectDeserializeFails(&buf, error.PacketFieldInvalid);
}

// An empty path has no path header, so a hdr_len announcing extra bytes is malformed. It must not make the payload be
// read from the wrong offset.
test "deserialize_scion_packet_empty_path_with_path_header" {
    var buf: [empty_path_packet.len + 4]u8 = undefined;
    @memcpy(buf[0..EMPTY_PATH_HDR_LEN], empty_path_packet[0..EMPTY_PATH_HDR_LEN]);
    buf[5] = (EMPTY_PATH_HDR_LEN + 4) / 4;
    @memcpy(buf[EMPTY_PATH_HDR_LEN..][0..4], &[_]u8{ 0xde, 0xad, 0xbe, 0xef });
    @memcpy(buf[EMPTY_PATH_HDR_LEN + 4 ..][0..3], "abc");
    try expectDeserializeFails(&buf, error.PacketFieldInvalid);
}

// The payload can continue in another buffer, so only the headers need to be in this one.
test "deserialize_scion_packet_without_payload" {
    const packet = try Packet.deserialize(empty_path_packet[0..EMPTY_PATH_HDR_LEN]);
    try std.testing.expectEqual(@as(u16, 3), packet.payload_len);
    try std.testing.expectEqual(@as(usize, 0), packet.payload.len);
    try std.testing.expectEqual(@as([*]const u8, &empty_path_packet) + EMPTY_PATH_HDR_LEN, packet.payload.ptr);
}

test "deserialize_scion_packet_truncated_path" {
    var buf: [EMPTY_PATH_HDR_LEN + 4]u8 = undefined;
    @memcpy(buf[0..EMPTY_PATH_HDR_LEN], empty_path_packet[0..EMPTY_PATH_HDR_LEN]);
    buf[5] = (EMPTY_PATH_HDR_LEN + 4) / 4;
    buf[8] = @intFromEnum(PathType.scion);
    try expectDeserializeFails(buf[0 .. EMPTY_PATH_HDR_LEN + 2], error.NotEnoughData);
}

// Only version 0 of the SCION header is defined.
test "deserialize_scion_packet_unknown_version" {
    var buf = empty_path_packet;
    buf[0] |= 0x10;
    try expectDeserializeFails(&buf, error.PacketFieldInvalid);
}

test "packet_round_trip_ipv6_addresses" {
    var packet = emptyPathPacket();
    packet.dst_addr_type = ADDR_TYPE_T16IP;
    packet.src_addr_type = ADDR_TYPE_T4IP;
    packet.dst_addr = .{ 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    try std.testing.expectEqual(@as(usize, 16 + 16 + 4), packet.addrHdrLen());
    var buf: [100]u8 = undefined;
    const n = try packet.serialize(&buf);
    @memcpy(buf[n..][0..3], "abc");
    const back = try Packet.deserialize(buf[0 .. n + 3]);
    try std.testing.expectEqual(ADDR_TYPE_T16IP, back.dst_addr_type);
    try std.testing.expectEqualSlices(u8, &packet.dst_addr, &back.dst_addr);
    try std.testing.expectEqualSlices(u8, packet.src_addr[0..4], back.src_addr[0..4]);
    try std.testing.expectEqualStrings("abc", back.payload);
}

test "packet_with_path_round_trip" {
    var packet: Packet = .{ .path_hdr = &raw_path_221_121 };
    packet.path_type = @intFromEnum(PathType.scion);
    packet.dst_ia = Ia.fromRaw(1);
    packet.src_ia = Ia.fromRaw(2);
    packet.payload_len = 5;
    try std.testing.expectEqual(@as(usize, 100), packet.pathHdrLen());
    var buf: [200]u8 = undefined;
    const n = try packet.serialize(&buf);
    try std.testing.expectEqual(@as(usize, 12 + 8 + 8 + 4 + 4), n);
    @memcpy(buf[n..][0..100], &raw_path_221_121);
    @memcpy(buf[n + 100 ..][0..5], "hello");
    const back = try Packet.deserialize(buf[0 .. n + 105]);
    try std.testing.expectEqualSlices(u8, &raw_path_221_121, back.path_hdr);
    try std.testing.expectEqualStrings("hello", back.payload);
}
