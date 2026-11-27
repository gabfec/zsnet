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

//! Tests of `path_metadata.zig`: the tests of csnet (`tests/unit/control_plane/test_path_metadata.c`) and the ones
//! of rsnet.

const std = @import("std");
const sys = @import("../sys.zig");
const Ia = @import("../ia.zig").Ia;
const AsEntry = @import("../common/as_entry.zig").AsEntry;
const LatencyInfo = @import("../common/as_entry.zig").LatencyInfo;
const BandwidthInfo = @import("../common/as_entry.zig").BandwidthInfo;
const StaticInfoExtension = @import("../common/as_entry.zig").StaticInfoExtension;
const path_metadata = @import("path_metadata.zig");
const PathMetadata = path_metadata.PathMetadata;
const PathInterface = path_metadata.PathInterface;
const GeoCoordinates = path_metadata.GeoCoordinates;
const IfId = path_metadata.IfId;

const gpa = sys.allocator;

fn parseIa(s: []const u8) !Ia {
    return Ia.parse(s);
}

fn interface(ia: Ia, id: IfId) PathInterface {
    return .{ .ia = ia, .id = id };
}

/// An AS entry with no static info extension.
fn makeAsEntry(local: Ia, cons_egress: u16) AsEntry {
    var entry: AsEntry = .{ .local = local, .mtu = 1400 };
    entry.hop_entry.hop_field.cons_egress = cons_egress;
    return entry;
}

const Three = struct {
    as1: Ia,
    as2: Ia,
    as3: Ia,
    interfaces: [4]PathInterface,
};

fn threeAsInterfaces() !Three {
    const as1 = try parseIa("1-ff00:0:110");
    const as2 = try parseIa("1-ff00:0:111");
    const as3 = try parseIa("1-ff00:0:112");
    return .{
        .as1 = as1,
        .as2 = as2,
        .as3 = as3,
        .interfaces = .{ interface(as1, 100), interface(as2, 101), interface(as2, 102), interface(as3, 103) },
    };
}

fn text(meta: *const PathMetadata, aw: *std.Io.Writer.Allocating) ![]const u8 {
    try meta.write(&aw.writer);
    return aw.written();
}

test "path_metadata_minimal" {
    const t = try threeAsInterfaces();
    var entries = [_]AsEntry{ makeAsEntry(t.as1, 100), makeAsEntry(t.as2, 102), makeAsEntry(t.as3, 0) };
    const refs = [_]*const AsEntry{ &entries[0], &entries[1], &entries[2] };

    var meta = try PathMetadata.collect(&t.interfaces, &refs, 1400, 1700000000);
    defer meta.deinit();

    try std.testing.expectEqual(@as(u32, 1400), meta.mtu);
    try std.testing.expectEqual(@as(i64, 1700000000), meta.expiry);

    try std.testing.expectEqual(@as(usize, 4), meta.interfaces.len);
    try std.testing.expect(meta.interfaces[0].eql(interface(t.as1, 100)));
    try std.testing.expect(meta.interfaces[3].eql(interface(t.as3, 103)));

    try std.testing.expectEqualSlices(Ia, &.{ t.as1, t.as2, t.as3 }, meta.ases);

    // No AS entry has a static info extension, so every collected value reports "unset".
    try std.testing.expectEqualSlices(?u64, &.{ null, null, null }, meta.latencies);
    try std.testing.expectEqualSlices(?u64, &.{ null, null, null }, meta.bandwidths);
    try std.testing.expectEqualSlices(path_metadata.LinkType, &.{ .unspecified, .unspecified }, meta.link_types);
    try std.testing.expectEqualSlices(?u32, &.{null}, meta.internal_hops);
    try std.testing.expectEqual(@as(usize, 4), meta.geo.len);
    for (meta.geo) |g| try std.testing.expect(g == null);
    try std.testing.expectEqual(@as(usize, 3), meta.notes.len);
    for (meta.notes) |n| try std.testing.expectEqual(@as(usize, 0), n.len);
}

// AS2 (the middle AS, spanning interfaces[1..2]) sets latency, bandwidth, geo, link type, internal hops, and a
// note. Verify each ends up at the right index, and everywhere else stays unset.
//
//   interfaces:   [0]100      [1]101   [2]102      [3]103
//                  AS1 <------------>   <------------> AS3
//                            AS2 (101 ingress, 102 egress)
//
//   link_types[0] = 100-101 (AS1-AS2)     link_types[1] = 102-103 (AS2-AS3)
//   internal_hops[0] = 101-102 (within AS2, where latency/bandwidth are set too)
test "path_metadata_static_info" {
    const t = try threeAsInterfaces();

    var as2_entry = makeAsEntry(t.as2, 102);
    const ingress_ifid: IfId = 101;
    var si: StaticInfoExtension = .{};

    // Latency/bandwidth/internal_hops between AS2's own ingress (101) and egress (102) interfaces: keyed by the
    // "other" (ingress) interface.
    var latency: LatencyInfo = .{};
    try latency.intra.put(gpa, ingress_ifid, 5000 * std.time.ns_per_us);
    si.latency = latency;

    var bandwidth: BandwidthInfo = .{};
    try bandwidth.intra.put(gpa, ingress_ifid, 1000);
    si.bandwidth = bandwidth;

    try si.internal_hops.put(gpa, ingress_ifid, 3);

    // Geo is keyed by the interface's own id: report it for AS2's egress interface (102).
    try si.geo.put(gpa, 102, .{ .latitude = 47.37, .longitude = 8.55 });

    // Link type is keyed by the interface's own id too, and resolved against its AS1-facing partner (100) to fill
    // link_types[0].
    try si.link_type.put(gpa, ingress_ifid, .direct);

    si.note = try gpa.dupe(u8, "hello from AS2");
    as2_entry.extensions.static_info = si;

    var entries = [_]AsEntry{ makeAsEntry(t.as1, 100), as2_entry, makeAsEntry(t.as3, 0) };
    defer entries[1].deinit();
    const refs = [_]*const AsEntry{ &entries[0], &entries[1], &entries[2] };

    var meta = try PathMetadata.collect(&t.interfaces, &refs, 1400, 1700000000);
    defer meta.deinit();

    // Only AS2's intra latency (keyed by its ingress ifid 101) was set above, which covers the AS2-internal
    // 101-102 hop, i.e. latencies[1]. AS1 and AS3 set nothing, so latencies[0] (AS1-AS2) and latencies[2]
    // (AS2-AS3) stay unset.
    try std.testing.expectEqual(@as(?u64, null), meta.latencies[0]);
    try std.testing.expectEqual(@as(?u64, 5000 * std.time.ns_per_us), meta.latencies[1]);
    try std.testing.expectEqual(@as(?u64, null), meta.latencies[2]);

    try std.testing.expectEqual(@as(?u64, null), meta.bandwidths[0]);
    try std.testing.expectEqual(@as(?u64, 1000), meta.bandwidths[1]);
    try std.testing.expectEqual(@as(?u64, null), meta.bandwidths[2]);

    try std.testing.expectEqual(@as(?u32, 3), meta.internal_hops[0]);

    const geo = meta.geo[2].?;
    try std.testing.expectEqual(@as(f32, 47.37), geo.latitude);
    try std.testing.expectEqual(@as(f32, 8.55), geo.longitude);
    try std.testing.expect(meta.geo[0] == null);

    try std.testing.expectEqual(path_metadata.LinkType.direct, meta.link_types[0]);
    try std.testing.expectEqual(path_metadata.LinkType.unspecified, meta.link_types[1]);

    try std.testing.expectEqualStrings("hello from AS2", meta.notes[1]);
    try std.testing.expectEqual(@as(usize, 0), meta.notes[0].len);
}

fn entryWithNote(ia: Ia, egress: u16, note: []const u8) !AsEntry {
    var entry = makeAsEntry(ia, egress);
    entry.extensions.static_info = .{ .note = try gpa.dupe(u8, note) };
    return entry;
}

// A duplicate note from the same AS is not repeated, but distinct notes from the same AS are joined with a newline.
test "path_metadata_notes_merge_and_dedup" {
    const as1 = try parseIa("1-ff00:0:110");
    const as2 = try parseIa("1-ff00:0:111");
    const interfaces = [_]PathInterface{ interface(as1, 10), interface(as2, 11) };

    var entries = [_]AsEntry{
        try entryWithNote(as1, 10, "foo"),
        try entryWithNote(as1, 10, "foo"),
        try entryWithNote(as1, 10, "bar"),
    };
    defer for (&entries) |*e| e.deinit();
    const refs = [_]*const AsEntry{ &entries[0], &entries[1], &entries[2] };

    var meta = try PathMetadata.collect(&interfaces, &refs, 1400, 1700000000);
    defer meta.deinit();

    try std.testing.expectEqualStrings("foo\nbar", meta.notes[0]);
    try std.testing.expectEqual(@as(usize, 0), meta.notes[1].len);
}

test "conflicting link types are unspecified and the max latency wins" {
    const as1 = try parseIa("1-ff00:0:110");
    const as2 = try parseIa("1-ff00:0:111");
    const interfaces = [_]PathInterface{ interface(as1, 10), interface(as2, 11) };

    var entry1 = makeAsEntry(as1, 10);
    var si1: StaticInfoExtension = .{};
    try si1.link_type.put(gpa, 10, .direct);
    var lat1: LatencyInfo = .{};
    try lat1.inter.put(gpa, 10, 3 * std.time.ns_per_ms);
    si1.latency = lat1;
    entry1.extensions.static_info = si1;
    defer entry1.deinit();

    var entry2 = makeAsEntry(as2, 0);
    var si2: StaticInfoExtension = .{};
    try si2.link_type.put(gpa, 11, .open_net);
    var lat2: LatencyInfo = .{};
    try lat2.inter.put(gpa, 11, 5 * std.time.ns_per_ms);
    si2.latency = lat2;
    entry2.extensions.static_info = si2;
    defer entry2.deinit();

    var meta = try PathMetadata.collect(&interfaces, &.{ &entry1, &entry2 }, 1400, 0);
    defer meta.deinit();

    try std.testing.expectEqualSlices(path_metadata.LinkType, &.{.unspecified}, meta.link_types);
    try std.testing.expectEqualSlices(?u64, &.{5 * std.time.ns_per_ms}, meta.latencies);
    try std.testing.expectEqual(@as(usize, 0), meta.internal_hops.len);
}

test "text has the sections of the C print" {
    const t = try threeAsInterfaces();
    var entries = [_]AsEntry{ makeAsEntry(t.as1, 100), makeAsEntry(t.as2, 102), makeAsEntry(t.as3, 0) };
    const refs = [_]*const AsEntry{ &entries[0], &entries[1], &entries[2] };
    var meta = try PathMetadata.collect(&t.interfaces, &refs, 1400, 1700000000);
    defer meta.deinit();

    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    const out = try text(&meta, &aw);

    try std.testing.expect(std.mem.startsWith(u8, out, "ASes:\n1-ff00:0:110, 1-ff00:0:111, 1-ff00:0:112, \nInterfaces:\n100, 101, 102, 103, \nMTU: 1400\n"));
    try std.testing.expect(std.mem.indexOf(u8, out, "Latencies:\n 100 > 101: unknown\n 101 > 102: unknown\n 102 > 103: unknown\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Bandwidths:\n 100 > 101: unknown\n 101 > 102: unknown\n 102 > 103: unknown\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Geo:\n 0: unknown\n 1: unknown\n 2: unknown\n 3: unknown\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Link Types:\n 0 > 1: unknown\n 2 > 3: unknown\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Internal Hops:\n 1-ff00:0:110: unknown\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, out, "Notes:\n"));
}

test "text of known values" {
    const t = try threeAsInterfaces();
    var as2_entry = makeAsEntry(t.as2, 102);
    var si: StaticInfoExtension = .{};
    var latency: LatencyInfo = .{};
    try latency.intra.put(gpa, 101, 12_345_678);
    si.latency = latency;
    var bandwidth: BandwidthInfo = .{};
    try bandwidth.intra.put(gpa, 101, 2500);
    si.bandwidth = bandwidth;
    try si.internal_hops.put(gpa, 101, 4);
    try si.geo.put(gpa, 102, .{ .latitude = 47.37, .longitude = -8.55, .address = try gpa.dupe(u8, "Zurich") });
    try si.link_type.put(gpa, 101, .multi_hop);
    si.note = try gpa.dupe(u8, "a note");
    as2_entry.extensions.static_info = si;
    var entries = [_]AsEntry{ makeAsEntry(t.as1, 100), as2_entry, makeAsEntry(t.as3, 0) };
    defer entries[1].deinit();
    const refs = [_]*const AsEntry{ &entries[0], &entries[1], &entries[2] };
    var meta = try PathMetadata.collect(&t.interfaces, &refs, 1400, 1700000000);
    defer meta.deinit();

    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    const out = try text(&meta, &aw);

    try std.testing.expect(std.mem.indexOf(u8, out, " 101 > 102: 12 ms\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, " 101 > 102: 2500 kbit/s\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, " 2: 47.37000,-8.55000 (Zurich)\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, " 0 > 1: multihop\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, " 2 > 3: unknown\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Internal Hops:\n 1-ff00:0:110: 4\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, out, "Notes:\n 1-ff00:0:111: \"a note\"\n"));
}

test "the metadata is cloned deeply" {
    const t = try threeAsInterfaces();
    var as2_entry = makeAsEntry(t.as2, 102);
    var si: StaticInfoExtension = .{};
    try si.geo.put(gpa, 102, .{ .latitude = 1.5, .longitude = 2.5, .address = try gpa.dupe(u8, "Somewhere") });
    si.note = try gpa.dupe(u8, "note");
    var latency: LatencyInfo = .{};
    try latency.intra.put(gpa, 101, 7);
    si.latency = latency;
    as2_entry.extensions.static_info = si;
    var entries = [_]AsEntry{ makeAsEntry(t.as1, 100), as2_entry, makeAsEntry(t.as3, 0) };
    defer entries[1].deinit();
    const refs = [_]*const AsEntry{ &entries[0], &entries[1], &entries[2] };
    var meta = try PathMetadata.collect(&t.interfaces, &refs, 1400, 5);
    var copy = try meta.clone();
    meta.deinit(); // the copy does not depend on the original
    defer copy.deinit();

    try std.testing.expectEqual(@as(u32, 1400), copy.mtu);
    try std.testing.expectEqual(@as(i64, 5), copy.expiry);
    try std.testing.expectEqual(@as(usize, 4), copy.interfaces.len);
    try std.testing.expectEqual(@as(?u64, 7), copy.latencies[1]);
    try std.testing.expectEqualStrings("Somewhere", copy.geo[2].?.address.?);
    try std.testing.expectEqualStrings("note", copy.notes[1]);
}

test "a metadata without interfaces or with an odd number of them is refused" {
    try std.testing.expectError(error.Generic, PathMetadata.collect(&.{}, &.{}, 1400, 0));
    const ia = try parseIa("1-ff00:0:110");
    try std.testing.expectError(error.Generic, PathMetadata.collect(&.{interface(ia, 1)}, &.{}, 1400, 0));
}

fn fixed5(value: f32, buf: []u8) ![]const u8 {
    var w: std.Io.Writer = .fixed(buf);
    try path_metadata.writeFixed5(&w, value);
    return w.buffered();
}

test "floats print like printf %.5f" {
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("47.37000", try fixed5(47.37, &buf));
    try std.testing.expectEqualStrings("-8.55000", try fixed5(-8.55, &buf));
    try std.testing.expectEqualStrings("0.00000", try fixed5(0.0, &buf));
    try std.testing.expectEqualStrings("-0.00000", try fixed5(-0.0, &buf));
    try std.testing.expectEqualStrings("0.50000", try fixed5(0.5, &buf));
    try std.testing.expectEqualStrings("-0.00000", try fixed5(-0.000001, &buf));
    try std.testing.expectEqualStrings("0.00001", try fixed5(0.00001, &buf));
    try std.testing.expectEqualStrings("180.00000", try fixed5(180.0, &buf));
    try std.testing.expectEqualStrings("16777216.00000", try fixed5(16777216.0, &buf));
    try std.testing.expectEqualStrings("0.12500", try fixed5(0.125, &buf));
    // The exact value of the float is 0.000005000000..., which is rounded up
    try std.testing.expectEqualStrings("nan", try fixed5(std.math.nan(f32), &buf));
    try std.testing.expectEqualStrings("-inf", try fixed5(-std.math.inf(f32), &buf));
    // Compare with the standard library on a few values
    const samples = [_]f32{ 0.1, 1.0 / 3.0, 46.948, 8.5417, -33.8688, 151.2093, 1e-7, 123456.789, 0.999995, 2.5e-6 };
    for (samples) |v| {
        var expected_buf: [64]u8 = undefined;
        const expected = try std.fmt.bufPrint(&expected_buf, "{d:.5}", .{@as(f64, v)});
        try std.testing.expectEqualStrings(expected, try fixed5(v, &buf));
    }
}
