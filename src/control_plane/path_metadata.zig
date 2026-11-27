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

//! Path metadata (csnet: lib/control_plane/path_metadata.c). The collected metadata of a path and its text output.
//! Everything is owned by the `PathMetadata` and allocated with `sys.allocator`.

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const Ia = @import("../ia.zig").Ia;
const AsEntry = @import("../common/as_entry.zig").AsEntry;

const gpa = sys.allocator;

/// An interface id (`scion_ifid`).
pub const IfId = u64;

/// An interface of a path: the AS and the interface id in it.
pub const PathInterface = struct {
    id: IfId,
    ia: Ia,

    pub fn eql(a: PathInterface, b: PathInterface) bool {
        return a.id == b.id and a.ia == b.ia;
    }
};

pub const GeoCoordinates = struct {
    latitude: f32 = std.math.nan(f32),
    longitude: f32 = std.math.nan(f32),
    address: ?[]u8 = null,

    pub fn deinit(self: *GeoCoordinates) void {
        if (self.address) |a| gpa.free(a);
        self.address = null;
    }
};

/// `enum scion_link_type`
pub const LinkType = enum(u32) {
    unspecified = 0,
    direct = 1,
    multi_hop = 2,
    open_net = 3,
};

/// The metadata of a path, the same data as `struct scion_path_metadata` (include/scion/scion_path.h, which documents
/// the meaning and the lengths of the per-interface arrays: N interfaces give N-1 latencies and bandwidths, N geo
/// positions, N/2 link types and N/2-1 internal hop counts). Unknown values are null.
pub const PathMetadata = struct {
    ases: []Ia = &.{},
    interfaces: []PathInterface = &.{},
    mtu: u32 = 0,
    /// Unix time in seconds.
    expiry: i64 = 0,
    /// Latencies in nanoseconds, null if unknown.
    latencies: []?u64 = &.{},
    /// kbit/s, null if unknown.
    bandwidths: []?u64 = &.{},
    geo: []?GeoCoordinates = &.{},
    link_types: []LinkType = &.{},
    internal_hops: []?u32 = &.{},
    notes: [][]u8 = &.{},

    pub fn deinit(self: *PathMetadata) void {
        if (self.ases.len > 0) gpa.free(self.ases);
        if (self.interfaces.len > 0) gpa.free(self.interfaces);
        if (self.latencies.len > 0) gpa.free(self.latencies);
        if (self.bandwidths.len > 0) gpa.free(self.bandwidths);
        for (self.geo) |*g| if (g.*) |*gg| gg.deinit();
        if (self.geo.len > 0) gpa.free(self.geo);
        if (self.link_types.len > 0) gpa.free(self.link_types);
        if (self.internal_hops.len > 0) gpa.free(self.internal_hops);
        for (self.notes) |n| gpa.free(n);
        if (self.notes.len > 0) gpa.free(self.notes);
        self.* = .{};
    }

    /// A deep copy.
    pub fn clone(self: *const PathMetadata) Error!PathMetadata {
        var m: PathMetadata = .{ .mtu = self.mtu, .expiry = self.expiry };
        errdefer m.deinit();
        m.ases = try dupeSlice(Ia, self.ases);
        m.interfaces = try dupeSlice(PathInterface, self.interfaces);
        m.latencies = try dupeSlice(?u64, self.latencies);
        m.bandwidths = try dupeSlice(?u64, self.bandwidths);
        m.link_types = try dupeSlice(LinkType, self.link_types);
        m.internal_hops = try dupeSlice(?u32, self.internal_hops);
        if (self.geo.len > 0) {
            // Entries that were not copied yet are null, so that deinit frees only the copied ones
            m.geo = try gpa.alloc(?GeoCoordinates, self.geo.len);
            @memset(m.geo, null);
            for (self.geo, m.geo) |src, *dst| {
                const g = src orelse continue;
                dst.* = .{ .latitude = g.latitude, .longitude = g.longitude };
                if (g.address) |a| dst.*.?.address = try gpa.dupe(u8, a);
            }
        }
        if (self.notes.len > 0) {
            m.notes = try gpa.alloc([]u8, self.notes.len);
            @memset(m.notes, &.{});
            for (self.notes, m.notes) |src, *dst| dst.* = try gpa.dupe(u8, src);
        }
        return m;
    }

    /// Collects the metadata of the path with the given interfaces from the AS entries of its segments
    /// (`as_entries` are the entries in the order of the ASes of the path).
    ///
    /// `interfaces` are the interfaces of the path in pairs of the interface the path leaves an AS at and the interface
    /// it enters the next AS at (so there is an even number of them, and at least two). The static information of the
    /// AS entries provides the latencies, bandwidths, geographical coordinates, link types, internal hops and notes.
    /// This is a slightly modified version of the algorithm of the Go implementation (staticinfo_accumulator.go).
    /// `error.Generic` if the interfaces are not in pairs.
    pub fn collect(interfaces: []const PathInterface, as_entries: []const *const AsEntry, mtu: u32, expiry: i64) Error!PathMetadata {
        if (interfaces.len == 0 or interfaces.len % 2 != 0) return error.Generic;

        // The interface at the other end of the link of every interface
        var remote: Remote = .{};
        defer remote.deinit();
        var i: usize = 0;
        while (i < interfaces.len) : (i += 2) {
            try remote.put(keyOf(interfaces[i]), keyOf(interfaces[i + 1]));
            try remote.put(keyOf(interfaces[i + 1]), keyOf(interfaces[i]));
        }

        var m: PathMetadata = .{ .mtu = mtu, .expiry = expiry };
        errdefer m.deinit();
        m.interfaces = try dupeSlice(PathInterface, interfaces);
        m.ases = try collectAses(interfaces);
        m.notes = try collectNotes(as_entries, m.ases);
        m.latencies = try collectIntra(u64, .latency, interfaces, as_entries, &remote);
        m.bandwidths = try collectIntra(u64, .bandwidth, interfaces, as_entries, &remote);
        m.geo = try collectGeo(interfaces, as_entries);
        m.link_types = try collectLinkTypes(interfaces, as_entries, &remote);
        m.internal_hops = try collectInternalHops(interfaces, as_entries);
        return m;
    }

    /// The text of `scion_path_print_metadata`.
    pub fn write(self: *const PathMetadata, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.writeAll("ASes:\n");
        for (self.ases) |ia| try w.print("{f}, ", .{ia});
        try w.writeAll("\nInterfaces:\n");
        for (self.interfaces) |interface| try w.print("{d}, ", .{interface.id});
        try w.print("\nMTU: {d}\n", .{self.mtu});

        if (sys.localtime(self.expiry)) |t| {
            try w.print("Expiry: {d:0>4}-{d:0>2}-{d:0>2} {d:0>2}:{d:0>2}:{d:0>2}\n", .{ t.year, t.month, t.day, t.hour, t.minute, t.second });
        }

        const n = self.interfaces.len;
        try w.writeAll("Latencies:\n");
        for (0..n -| 1) |i| {
            try w.print(" {d} > {d}: ", .{ self.interfaces[i].id, self.interfaces[i + 1].id });
            if (optionalAt(u64, self.latencies, i)) |ns| {
                try w.print("{d} ms\n", .{ns / std.time.ns_per_ms});
            } else {
                try w.writeAll("unknown\n");
            }
        }

        try w.writeAll("Bandwidths:\n");
        for (0..n -| 1) |i| {
            try w.print(" {d} > {d}: ", .{ self.interfaces[i].id, self.interfaces[i + 1].id });
            if (optionalAt(u64, self.bandwidths, i)) |kbps| {
                if (kbps == 0) try w.writeAll("unknown\n") else try w.print("{d} kbit/s\n", .{kbps});
            } else {
                try w.writeAll("unknown\n");
            }
        }

        try w.writeAll("Geo:\n");
        for (0..n) |i| {
            try w.print(" {d}: ", .{i});
            const geo = if (i < self.geo.len) self.geo[i] else null;
            if (geo) |g| {
                try writeFixed5(w, g.latitude);
                try w.writeByte(',');
                try writeFixed5(w, g.longitude);
                if (g.address) |a| try w.print(" ({s})", .{a});
            } else {
                try w.writeAll("unknown");
            }
            try w.writeByte('\n');
        }

        try w.writeAll("Link Types:\n");
        for (0..n / 2) |i| {
            try w.print(" {d} > {d}: ", .{ 2 * i, 2 * i + 1 });
            const link_type: LinkType = if (i < self.link_types.len) self.link_types[i] else .unspecified;
            try w.writeAll(switch (link_type) {
                .unspecified => "unknown",
                .direct => "direct",
                .multi_hop => "multihop",
                .open_net => "opennet",
            });
            try w.writeByte('\n');
        }

        try w.writeAll("Internal Hops:\n");
        for (0..(n -| 2) / 2) |i| {
            try w.print(" {f}: ", .{self.interfaces[2 * i].ia});
            if (optionalAt(u32, self.internal_hops, i)) |hops| {
                if (hops == 0) try w.writeAll("unknown\n") else try w.print("{d}\n", .{hops});
            } else {
                try w.writeAll("unknown\n");
            }
        }

        try w.writeAll("Notes:\n");
        const count = @min(self.ases.len, self.notes.len);
        for (self.ases[0..count], self.notes[0..count]) |ia, note| {
            if (note.len > 0) try w.print(" {f}: \"{s}\"\n", .{ ia, note });
        }
    }

    /// Prints the text to the standard output (`sys.print`).
    pub fn print(self: *const PathMetadata) void {
        var aw: std.Io.Writer.Allocating = .init(gpa);
        defer aw.deinit();
        self.write(&aw.writer) catch return;
        printText(aw.written());
    }
};

/// Prints a text to the standard output with the stdio of the C library, like `sys.print` but without a limit on
/// the length (`sys.print` cuts its output at 1023 bytes). A NUL byte ends the text.
pub fn printText(text: []const u8) void {
    var rest = std.mem.sliceTo(text, 0);
    while (rest.len > 0) {
        const chunk = rest[0..@min(rest.len, 1000)];
        sys.print("{s}", .{chunk});
        rest = rest[chunk.len..];
    }
}

fn dupeSlice(comptime T: type, items: []const T) Error![]T {
    if (items.len == 0) return &.{};
    return gpa.dupe(T, items);
}

fn optionalAt(comptime T: type, items: []const ?T, i: usize) ?T {
    return if (i < items.len) items[i] else null;
}

/// Writes a float like printf's "%.5f" (rounding half to even on the exact binary value), without the float
/// formatting code of the standard library.
pub fn writeFixed5(w: *std.Io.Writer, value: f32) std.Io.Writer.Error!void {
    const bits: u32 = @bitCast(value);
    const negative = bits >> 31 != 0;
    const biased: u32 = (bits >> 23) & 0xff;
    const fraction: u32 = bits & 0x7fffff;
    if (biased == 0xff) {
        const text = if (fraction != 0) "nan" else "inf";
        return w.print("{s}{s}", .{ if (negative) "-" else "", text });
    }
    // value = mantissa * 2^exponent
    const mantissa: u128 = if (biased == 0) fraction else fraction | 0x800000;
    const exponent: i32 = @as(i32, if (biased == 0) 1 else @intCast(biased)) - 127 - 23;

    var whole: u128 = undefined;
    var hundred_thousandths: u32 = 0; // the fraction in units of 1e-5
    if (exponent >= 0) {
        whole = mantissa << @intCast(exponent);
    } else {
        // round(mantissa * 1e5 / 2^shift), half to even
        const shift: u32 = @intCast(-exponent);
        const scaled = mantissa * 100000;
        var q: u128 = 0;
        if (shift < 128) {
            const sh: u7 = @intCast(shift);
            q = scaled >> sh;
            const rem = scaled & ((@as(u128, 1) << sh) - 1);
            const half = @as(u128, 1) << (sh - 1);
            if (rem > half or (rem == half and q & 1 == 1)) q += 1;
        }
        whole = q / 100000;
        hundred_thousandths = @intCast(q % 100000);
    }
    try w.print("{s}{d}.{d:0>5}", .{ if (negative) "-" else "", whole, hundred_thousandths });
}

// ---------------------------------------------------------------------------------------------------------------
// Collecting

/// An interface of an AS, ordered by AS and then interface id.
const Key = struct {
    ia: u64,
    id: u64,

    fn eql(a: Key, b: Key) bool {
        return a.ia == b.ia and a.id == b.id;
    }

    fn less(a: Key, b: Key) bool {
        return a.ia < b.ia or (a.ia == b.ia and a.id < b.id);
    }
};

fn keyOf(i: PathInterface) Key {
    return .{ .ia = i.ia.raw(), .id = i.id };
}

/// The id of an interface in an intra-AS map. The C library reads the 64 bit key as a 16 bit integer.
fn ifid16(id: IfId) IfId {
    return @as(u16, @truncate(id));
}

/// For every interface the interface at the other end of its link.
const Remote = struct {
    const Entry = struct { local: Key, remote: Key };
    list: std.ArrayList(Entry) = .empty,

    fn deinit(self: *Remote) void {
        self.list.deinit(gpa);
    }

    fn put(self: *Remote, local: Key, remote: Key) Error!void {
        for (self.list.items) |*e| {
            if (e.local.eql(local)) {
                e.remote = remote;
                return;
            }
        }
        try self.list.append(gpa, .{ .local = local, .remote = remote });
    }

    fn get(self: *const Remote, local: Key) ?Key {
        for (self.list.items) |e| if (e.local.eql(local)) return e.remote;
        return null;
    }
};

/// A value per hop, which is the pair of the interfaces of its ends in either order.
fn HopMap(comptime T: type) type {
    return struct {
        const Self = @This();
        const Entry = struct { a: Key, b: Key, value: T };
        list: std.ArrayList(Entry) = .empty,

        fn deinit(self: *Self) void {
            self.list.deinit(gpa);
        }

        fn find(self: *const Self, x: Key, y: Key) ?*Entry {
            const a = if (y.less(x)) y else x;
            const b = if (y.less(x)) x else y;
            for (self.list.items) |*e| if (e.a.eql(a) and e.b.eql(b)) return e;
            return null;
        }

        fn get(self: *const Self, x: Key, y: Key) ?T {
            return if (self.find(x, y)) |e| e.value else null;
        }

        fn put(self: *Self, x: Key, y: Key, value: T) Error!void {
            if (self.find(x, y)) |e| {
                e.value = value;
                return;
            }
            const a = if (y.less(x)) y else x;
            const b = if (y.less(x)) x else y;
            try self.list.append(gpa, .{ .a = a, .b = b, .value = value });
        }

        /// Keeps, per hop, the largest value.
        fn putMax(self: *Self, x: Key, y: Key, value: T) Error!void {
            if (self.find(x, y)) |e| {
                if (e.value < value) e.value = value;
                return;
            }
            try self.put(x, y, value);
        }
    };
}

fn collectAses(interfaces: []const PathInterface) Error![]Ia {
    const len = interfaces.len / 2 + 1;
    const ases = try gpa.alloc(Ia, len);
    ases[0] = interfaces[0].ia;
    for (1..len) |i| ases[i] = interfaces[2 * i - 1].ia;
    return ases;
}

/// The egress interface of an AS entry as the key of the C library: the egress interface of the hop field.
fn egressKey(entry: *const AsEntry) Key {
    return .{ .ia = entry.local.raw(), .id = entry.hop_entry.hop_field.cons_egress };
}

const IntraKind = enum { latency, bandwidth };

/// The latencies (in ns) or the bandwidths (in kbit/s) of the hops between consecutive interfaces. Unset bandwidths
/// of 0 are unknown, too.
fn collectIntra(
    comptime T: type,
    comptime kind: IntraKind,
    interfaces: []const PathInterface,
    as_entries: []const *const AsEntry,
    remote: *const Remote,
) Error![]?T {
    var hops: HopMap(T) = .{};
    defer hops.deinit();
    for (as_entries) |entry| {
        const info = entry.extensions.static_info orelse continue;
        const egress = egressKey(entry);
        const maps = switch (kind) {
            .latency => blk: {
                const l = info.latency orelse continue;
                break :blk .{ &l.intra, &l.inter };
            },
            .bandwidth => blk: {
                const b = info.bandwidth orelse continue;
                break :blk .{ &b.intra, &b.inter };
            },
        };
        // Egress to sibling child, core or peer interfaces
        var it = maps[0].iterator();
        while (it.next()) |kv| {
            try hops.putMax(egress, .{ .ia = entry.local.raw(), .id = ifid16(kv.key_ptr.*) }, kv.value_ptr.*);
        }
        // Local peer to remote peer interface
        var it_inter = maps[1].iterator();
        while (it_inter.next()) |kv| {
            const local: Key = .{ .ia = entry.local.raw(), .id = ifid16(kv.key_ptr.*) };
            if (remote.get(local)) |remote_if| try hops.putMax(local, remote_if, kv.value_ptr.*);
        }
    }

    const out = try gpa.alloc(?T, interfaces.len - 1);
    for (out, 0..) |*o, i| {
        o.* = hops.get(keyOf(interfaces[i]), keyOf(interfaces[i + 1]));
        if (kind == .bandwidth and o.* != null and o.*.? == 0) o.* = null;
    }
    return out;
}

fn collectGeo(interfaces: []const PathInterface, as_entries: []const *const AsEntry) Error![]?GeoCoordinates {
    const out = try gpa.alloc(?GeoCoordinates, interfaces.len);
    @memset(out, null);
    errdefer {
        for (out) |*g| if (g.*) |*gg| gg.deinit();
        gpa.free(out);
    }
    for (interfaces, out) |interface, *dst| {
        // The geo of a later AS entry replaces the one of an earlier entry for the same interface
        var i = as_entries.len;
        while (i > 0) {
            i -= 1;
            const entry = as_entries[i];
            if (entry.local != interface.ia) continue;
            const info = entry.extensions.static_info orelse continue;
            const g = info.geo.get(interface.id) orelse continue;
            dst.* = .{ .latitude = g.latitude, .longitude = g.longitude };
            if (g.address) |a| dst.*.?.address = try gpa.dupe(u8, a);
            break;
        }
    }
    return out;
}

fn collectLinkTypes(interfaces: []const PathInterface, as_entries: []const *const AsEntry, remote: *const Remote) Error![]LinkType {
    var hops: HopMap(LinkType) = .{};
    defer hops.deinit();
    for (as_entries) |entry| {
        const info = entry.extensions.static_info orelse continue;
        var it = info.link_type.iterator();
        while (it.next()) |kv| {
            const local: Key = .{ .ia = entry.local.raw(), .id = ifid16(kv.key_ptr.*) };
            const remote_if = remote.get(local) orelse continue;
            if (hops.get(local, remote_if)) |previous| {
                // Handle conflicts by using link type unspecified
                if (previous != kv.value_ptr.*) try hops.put(local, remote_if, .unspecified);
            } else {
                try hops.put(local, remote_if, kv.value_ptr.*);
            }
        }
    }

    const out = try gpa.alloc(LinkType, interfaces.len / 2);
    for (out, 0..) |*o, i| {
        o.* = hops.get(keyOf(interfaces[2 * i]), keyOf(interfaces[2 * i + 1])) orelse .unspecified;
    }
    return out;
}

fn collectInternalHops(interfaces: []const PathInterface, as_entries: []const *const AsEntry) Error![]?u32 {
    var hops: HopMap(u32) = .{};
    defer hops.deinit();
    for (as_entries) |entry| {
        const info = entry.extensions.static_info orelse continue;
        const egress = egressKey(entry);
        var it = info.internal_hops.iterator();
        while (it.next()) |kv| {
            try hops.putMax(egress, .{ .ia = entry.local.raw(), .id = ifid16(kv.key_ptr.*) }, kv.value_ptr.*);
        }
    }

    const out = try gpa.alloc(?u32, (interfaces.len -| 2) / 2);
    for (out, 0..) |*o, i| {
        o.* = hops.get(keyOf(interfaces[2 * i + 1]), keyOf(interfaces[2 * i + 2]));
        if (o.* != null and o.*.? == 0) o.* = null;
    }
    return out;
}

/// One note per AS of the path: the distinct notes of the AS joined with a newline, empty if there is none.
fn collectNotes(as_entries: []const *const AsEntry, ases: []const Ia) Error![][]u8 {
    const notes = try gpa.alloc([]u8, ases.len);
    var done: usize = 0;
    errdefer {
        for (notes[0..done]) |n| gpa.free(n);
        gpa.free(notes);
    }
    for (ases) |ia| {
        var joined: std.ArrayList(u8) = .empty;
        errdefer joined.deinit(gpa);
        for (as_entries, 0..) |entry, idx| {
            if (entry.local != ia) continue;
            const note = (entry.extensions.static_info orelse continue).note orelse continue;
            // Only add a note that was not added yet
            var duplicate = false;
            for (as_entries[0..idx]) |earlier| {
                if (earlier.local != ia) continue;
                const other = (earlier.extensions.static_info orelse continue).note orelse continue;
                if (std.mem.eql(u8, other, note)) {
                    duplicate = true;
                    break;
                }
            }
            if (duplicate) continue;
            if (joined.items.len > 0) try joined.append(gpa, '\n');
            try joined.appendSlice(gpa, note);
        }
        notes[done] = try joined.toOwnedSlice(gpa);
        done += 1;
    }
    return notes;
}

test {
    _ = @import("path_metadata_tests.zig");
}
