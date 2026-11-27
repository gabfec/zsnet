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

//! The messages of the control service that the segment lookup needs: `SegmentsRequest`, `SegmentsResponse` and what
//! they contain (rsnet/src/control_plane/proto.rs and csnet/proto/ have the schema), decoded by hand from
//! `protobuf.zig`. Internal to NET.

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const pb = @import("protobuf.zig");

const gpa = sys.allocator;

/// The gRPC method that returns segments.
pub const SEGMENTS_PATH = "/proto.control_plane.v1.SegmentLookupService/Segments";

/// The keys of the map `SegmentsResponse.segments` (`SegmentType` of the protobuf definition).
pub const SEGMENT_TYPE_UP = 1;
pub const SEGMENT_TYPE_DOWN = 2;
pub const SEGMENT_TYPE_CORE = 3;

/// `proto.control_plane.v1.SegmentsRequest`
pub const SegmentsRequest = struct {
    src_isd_as: u64 = 0,
    dst_isd_as: u64 = 0,

    /// Appends the encoded message (like in proto3, zero values are left out).
    pub fn encode(self: SegmentsRequest, out: *std.ArrayList(u8)) Error!void {
        try pb.putVarintField(out, 1, self.src_isd_as);
        try pb.putVarintField(out, 2, self.dst_isd_as);
    }

    pub fn decode(bytes: []const u8) Error!SegmentsRequest {
        var m: SegmentsRequest = .{};
        var r = pb.Reader.init(bytes);
        while (try r.next()) |f| switch (f.number) {
            1 => m.src_isd_as = try pb.Reader.expectVarint(f),
            2 => m.dst_isd_as = try pb.Reader.expectVarint(f),
            else => {},
        };
        return m;
    }
};

/// `proto.control_plane.v1.SegmentsResponse`: only the first entry of the map `segments` is used (the segments of one
/// type), as csnet does.
pub const SegmentsGroup = struct {
    /// The key of the entry: the type of the segments, 0 if the entry has no key.
    key: i32 = 0,
    /// The encoded message `Segments`; empty if the entry has no value.
    segments: []const u8 = &.{},
};

/// The first entry of a `SegmentsResponse`, null if it has none.
pub fn firstSegmentsGroup(bytes: []const u8) Error!?SegmentsGroup {
    var r = pb.Reader.init(bytes);
    while (try r.next()) |f| {
        if (f.number != 1) continue;
        const entry = try pb.Reader.expectBytes(f);
        var group: SegmentsGroup = .{};
        var er = pb.Reader.init(entry);
        while (try er.next()) |ef| switch (ef.number) {
            1 => group.key = ef.int32(),
            2 => group.segments = try pb.Reader.expectBytes(ef),
            else => {},
        };
        return group;
    }
    return null;
}

/// `proto.control_plane.v1.SegmentInformation`
pub const SegmentInformation = struct {
    timestamp: i64 = 0,
    segment_id: u32 = 0,

    pub fn decode(bytes: []const u8) Error!SegmentInformation {
        var m: SegmentInformation = .{};
        var r = pb.Reader.init(bytes);
        while (try r.next()) |f| switch (f.number) {
            1 => m.timestamp = @bitCast(try pb.Reader.expectVarint(f)),
            2 => m.segment_id = @truncate(try pb.Reader.expectVarint(f)),
            else => {},
        };
        return m;
    }
};

/// `proto.control_plane.v1.HopField`
pub const HopField = struct {
    ingress: u64 = 0,
    egress: u64 = 0,
    exp_time: u32 = 0,
    mac: []const u8 = &.{},

    pub fn decode(bytes: []const u8) Error!HopField {
        var m: HopField = .{};
        var r = pb.Reader.init(bytes);
        while (try r.next()) |f| switch (f.number) {
            1 => m.ingress = try pb.Reader.expectVarint(f),
            2 => m.egress = try pb.Reader.expectVarint(f),
            3 => m.exp_time = @truncate(try pb.Reader.expectVarint(f)),
            4 => m.mac = try pb.Reader.expectBytes(f),
            else => {},
        };
        return m;
    }
};

/// `proto.control_plane.v1.HopEntry`; the hop field is null if it is missing.
pub const HopEntry = struct {
    hop_field: ?HopField = null,
    ingress_mtu: u32 = 0,

    pub fn decode(bytes: []const u8) Error!HopEntry {
        var m: HopEntry = .{};
        var r = pb.Reader.init(bytes);
        while (try r.next()) |f| switch (f.number) {
            1 => m.hop_field = try HopField.decode(try pb.Reader.expectBytes(f)),
            2 => m.ingress_mtu = @truncate(try pb.Reader.expectVarint(f)),
            else => {},
        };
        return m;
    }
};

/// `proto.control_plane.v1.PeerEntry`
pub const PeerEntry = struct {
    peer_isd_as: u64 = 0,
    peer_interface: u64 = 0,
    peer_mtu: u32 = 0,
    hop_field: ?HopField = null,

    pub fn decode(bytes: []const u8) Error!PeerEntry {
        var m: PeerEntry = .{};
        var r = pb.Reader.init(bytes);
        while (try r.next()) |f| switch (f.number) {
            1 => m.peer_isd_as = try pb.Reader.expectVarint(f),
            2 => m.peer_interface = try pb.Reader.expectVarint(f),
            3 => m.peer_mtu = @truncate(try pb.Reader.expectVarint(f)),
            4 => m.hop_field = try HopField.decode(try pb.Reader.expectBytes(f)),
            else => {},
        };
        return m;
    }
};

/// The messages around an AS entry, down to the `ASEntrySignedBody` (its signature is verified by `segment.zig` before,
/// if the network has TRCs): the bytes of the body of `AsEntry.signed.header_and_body`. Null if a message is missing.
pub fn asEntryBody(as_entry: []const u8) Error!?[]const u8 {
    // proto.control_plane.v1.ASEntry { proto.crypto.v1.SignedMessage signed = 1 }
    var signed: ?[]const u8 = null;
    var r = pb.Reader.init(as_entry);
    while (try r.next()) |f| {
        if (f.number == 1) signed = try pb.Reader.expectBytes(f);
    }
    const signed_bytes = signed orelse return null;
    // SignedMessage { bytes header_and_body = 1; bytes signature = 2 }
    var header_and_body: []const u8 = &.{};
    var sr = pb.Reader.init(signed_bytes);
    while (try sr.next()) |f| {
        if (f.number == 1) header_and_body = try pb.Reader.expectBytes(f);
    }
    // HeaderAndBodyInternal { bytes header = 1; bytes body = 2 }
    var body: []const u8 = &.{};
    var hr = pb.Reader.init(header_and_body);
    while (try hr.next()) |f| {
        if (f.number == 2) body = try pb.Reader.expectBytes(f);
    }
    return body;
}

// ---------------------------------------------------------------------------------------------------------------
// The signatures of the AS entries (proto.crypto.v1) and the trust material service (proto.control_plane.v1, cppki)

/// The gRPC methods of the trust material service.
pub const CHAINS_PATH = "/proto.control_plane.v1.TrustMaterialService/Chains";
pub const TRC_PATH = "/proto.control_plane.v1.TrustMaterialService/TRC";

/// `proto.crypto.v1.SignedMessage`
pub const SignedMessage = struct {
    header_and_body: []const u8 = &.{},
    signature: []const u8 = &.{},

    pub fn decode(bytes: []const u8) Error!SignedMessage {
        var m: SignedMessage = .{};
        var r = pb.Reader.init(bytes);
        while (try r.next()) |f| switch (f.number) {
            1 => m.header_and_body = try pb.Reader.expectBytes(f),
            2 => m.signature = try pb.Reader.expectBytes(f),
            else => {},
        };
        return m;
    }
};

/// `proto.crypto.v1.HeaderAndBodyInternal`
pub const HeaderAndBody = struct {
    header: []const u8 = &.{},
    body: []const u8 = &.{},

    pub fn decode(bytes: []const u8) Error!HeaderAndBody {
        var m: HeaderAndBody = .{};
        var r = pb.Reader.init(bytes);
        while (try r.next()) |f| switch (f.number) {
            1 => m.header = try pb.Reader.expectBytes(f),
            2 => m.body = try pb.Reader.expectBytes(f),
            else => {},
        };
        return m;
    }
};

/// `proto.crypto.v1.Header`
pub const SignedHeader = struct {
    signature_algorithm: i32 = 0,
    verification_key_id: []const u8 = &.{},
    associated_data_length: i32 = 0,

    pub fn decode(bytes: []const u8) Error!SignedHeader {
        var m: SignedHeader = .{};
        var r = pb.Reader.init(bytes);
        while (try r.next()) |f| switch (f.number) {
            1 => m.signature_algorithm = (try checkVarint(f)).int32(),
            2 => m.verification_key_id = try pb.Reader.expectBytes(f),
            5 => m.associated_data_length = (try checkVarint(f)).int32(),
            else => {},
        };
        return m;
    }
};

fn checkVarint(f: pb.Field) Error!pb.Field {
    _ = try pb.Reader.expectVarint(f);
    return f;
}

/// `proto.control_plane.v1.VerificationKeyID`
pub const VerificationKeyId = struct {
    isd_as: u64 = 0,
    subject_key_id: []const u8 = &.{},
    trc_base: u64 = 0,
    trc_serial: u64 = 0,

    pub fn decode(bytes: []const u8) Error!VerificationKeyId {
        var m: VerificationKeyId = .{};
        var r = pb.Reader.init(bytes);
        while (try r.next()) |f| switch (f.number) {
            1 => m.isd_as = try pb.Reader.expectVarint(f),
            2 => m.subject_key_id = try pb.Reader.expectBytes(f),
            3 => m.trc_base = try pb.Reader.expectVarint(f),
            4 => m.trc_serial = try pb.Reader.expectVarint(f),
            else => {},
        };
        return m;
    }
};

/// The `isd_as` of an `ASEntrySignedBody`.
pub fn asEntryBodyIa(body: []const u8) Error!u64 {
    var ia: u64 = 0;
    var r = pb.Reader.init(body);
    while (try r.next()) |f| {
        if (f.number == 1) ia = try pb.Reader.expectVarint(f);
    }
    return ia;
}

/// The `signed` message of an `ASEntry`, null if it has none.
pub fn asEntrySigned(as_entry: []const u8) Error!?[]const u8 {
    var signed: ?[]const u8 = null;
    var r = pb.Reader.init(as_entry);
    while (try r.next()) |f| {
        if (f.number == 1) signed = try pb.Reader.expectBytes(f);
    }
    return signed;
}

/// `proto.control_plane.v1.ChainsRequest`, with the date as a `google.protobuf.Timestamp` in seconds.
pub fn encodeChainsRequest(out: *std.ArrayList(u8), isd_as: u64, subject_key_id: []const u8, date: i64) Error!void {
    try pb.putVarintField(out, 1, isd_as);
    if (subject_key_id.len > 0) try pb.putBytesField(out, 2, subject_key_id);
    var ts_buf: [16]u8 = undefined;
    var ts: std.ArrayList(u8) = .initBuffer(&ts_buf);
    if (date != 0) {
        ts.appendAssumeCapacity(0x08);
        var v: u64 = @bitCast(date);
        while (v >= 0x80) : (v >>= 7) ts.appendAssumeCapacity(@as(u8, @truncate(v)) | 0x80);
        ts.appendAssumeCapacity(@truncate(v));
    }
    try pb.putBytesField(out, 3, ts.items);
}

/// The `as_cert` and `ca_cert` of a `Chain`.
pub const Chain = struct {
    as_cert: []const u8 = &.{},
    ca_cert: []const u8 = &.{},

    pub fn decode(bytes: []const u8) Error!Chain {
        var m: Chain = .{};
        var r = pb.Reader.init(bytes);
        while (try r.next()) |f| switch (f.number) {
            1 => m.as_cert = try pb.Reader.expectBytes(f),
            2 => m.ca_cert = try pb.Reader.expectBytes(f),
            else => {},
        };
        return m;
    }
};

/// `proto.control_plane.v1.TRCRequest`
pub fn encodeTrcRequest(out: *std.ArrayList(u8), isd: u32, base: u64, serial: u64) Error!void {
    try pb.putVarintField(out, 1, isd);
    try pb.putVarintField(out, 2, base);
    try pb.putVarintField(out, 3, serial);
}

/// The `trc` of a `TRCResponse`.
pub fn trcOfResponse(bytes: []const u8) Error![]const u8 {
    var trc: []const u8 = &.{};
    var r = pb.Reader.init(bytes);
    while (try r.next()) |f| {
        if (f.number == 1) trc = try pb.Reader.expectBytes(f);
    }
    return trc;
}

const testing = std.testing;

test "proto: segments request" {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try (SegmentsRequest{ .src_isd_as = 0x1ff0000000111, .dst_isd_as = 0x1ff0000000110 }).encode(&out);
    const m = try SegmentsRequest.decode(out.items);
    try testing.expectEqual(@as(u64, 0x1ff0000000111), m.src_isd_as);
    try testing.expectEqual(@as(u64, 0x1ff0000000110), m.dst_isd_as);

    // zero fields are not written
    out.clearRetainingCapacity();
    try (SegmentsRequest{}).encode(&out);
    try testing.expectEqual(@as(usize, 0), out.items.len);
    try testing.expectEqual(SegmentsRequest{}, try SegmentsRequest.decode(&.{}));

    // unknown fields are skipped, a field of the wrong type is an error
    try testing.expectEqual(@as(u64, 5), (try SegmentsRequest.decode(&.{ 0x08, 0x05, 0x1a, 0x01, 'x' })).src_isd_as);
    try testing.expectError(error.ControlServiceResponseInvalid, SegmentsRequest.decode(&.{ 0x0a, 0x00 }));
}

test "proto: first segments group" {
    var group: std.ArrayList(u8) = .empty;
    defer group.deinit(gpa);
    try pb.putVarintField(&group, 1, 3);
    try pb.putBytesField(&group, 2, "segments");
    var response: std.ArrayList(u8) = .empty;
    defer response.deinit(gpa);
    try pb.putBytesField(&response, 1, group.items);
    try pb.putBytesField(&response, 1, "ignored: the second entry");
    const g = (try firstSegmentsGroup(response.items)).?;
    try testing.expectEqual(@as(i32, SEGMENT_TYPE_CORE), g.key);
    try testing.expectEqualStrings("segments", g.segments);

    try testing.expectEqual(@as(?SegmentsGroup, null), try firstSegmentsGroup(&.{}));
    // an entry without key and value
    var empty: std.ArrayList(u8) = .empty;
    defer empty.deinit(gpa);
    try pb.putBytesField(&empty, 1, "");
    try testing.expectEqual(SegmentsGroup{}, (try firstSegmentsGroup(empty.items)).?);
    try testing.expectError(error.ControlServiceResponseInvalid, firstSegmentsGroup(&.{ 0x0a, 0x05 }));
}

test "proto: leaf messages" {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try pb.putVarintField(&out, 1, @bitCast(@as(i64, 1_700_000_000)));
    try pb.putVarintField(&out, 2, 0x11234);
    const info = try SegmentInformation.decode(out.items);
    try testing.expectEqual(@as(i64, 1_700_000_000), info.timestamp);
    // the segment id is a uint32 in the protobuf definition: not cut down here
    try testing.expectEqual(@as(u32, 0x11234), info.segment_id);

    out.clearRetainingCapacity();
    try pb.putVarintField(&out, 1, 4);
    try pb.putVarintField(&out, 2, 5);
    try pb.putVarintField(&out, 3, 63);
    try pb.putBytesField(&out, 4, &.{ 1, 2, 3, 4, 5, 6 });
    const hf = try HopField.decode(out.items);
    try testing.expectEqual(@as(u64, 4), hf.ingress);
    try testing.expectEqual(@as(u64, 5), hf.egress);
    try testing.expectEqual(@as(u32, 63), hf.exp_time);
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4, 5, 6 }, hf.mac);

    var entry: std.ArrayList(u8) = .empty;
    defer entry.deinit(gpa);
    try pb.putBytesField(&entry, 1, out.items);
    try pb.putVarintField(&entry, 2, 1472);
    const he = try HopEntry.decode(entry.items);
    try testing.expectEqual(@as(u32, 1472), he.ingress_mtu);
    try testing.expectEqual(@as(u64, 5), he.hop_field.?.egress);
    try testing.expectEqual(@as(?HopField, null), (try HopEntry.decode(&.{})).hop_field);

    var peer: std.ArrayList(u8) = .empty;
    defer peer.deinit(gpa);
    try pb.putVarintField(&peer, 1, 0x1ff0000000130);
    try pb.putVarintField(&peer, 2, 7);
    try pb.putVarintField(&peer, 3, 1400);
    try pb.putBytesField(&peer, 4, out.items);
    const pe = try PeerEntry.decode(peer.items);
    try testing.expectEqual(@as(u64, 0x1ff0000000130), pe.peer_isd_as);
    try testing.expectEqual(@as(u64, 7), pe.peer_interface);
    try testing.expectEqual(@as(u32, 1400), pe.peer_mtu);
    try testing.expectEqual(@as(u64, 4), pe.hop_field.?.ingress);
}

test "proto: the body of a signed AS entry" {
    var hb: std.ArrayList(u8) = .empty;
    defer hb.deinit(gpa);
    try pb.putBytesField(&hb, 1, "header");
    try pb.putBytesField(&hb, 2, "the body");
    var signed: std.ArrayList(u8) = .empty;
    defer signed.deinit(gpa);
    try pb.putBytesField(&signed, 1, hb.items);
    try pb.putBytesField(&signed, 2, "signature");
    var entry: std.ArrayList(u8) = .empty;
    defer entry.deinit(gpa);
    try pb.putBytesField(&entry, 1, signed.items);
    try testing.expectEqualStrings("the body", (try asEntryBody(entry.items)).?);
    // no signed message
    try testing.expectEqual(@as(?[]const u8, null), try asEntryBody(&.{}));
}
