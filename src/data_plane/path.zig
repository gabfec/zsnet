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

//! SCION paths and their headers (csnet: lib/data_plane/path.c). The metadata of a path is
//! `control_plane/path_metadata.zig`.

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const Ia = @import("../ia.zig").Ia;
const SocketAddr = @import("../addr.zig").SocketAddr;
const info_field = @import("../common/info_field.zig");
const hop_field = @import("../common/hop_field.zig");
const InfoField = info_field.InfoField;
const HopField = hop_field.HopField;
const INFO_LEN = info_field.INFO_LEN;
const HOP_LEN = hop_field.HOP_LEN;
const path_metadata = @import("../control_plane/path_metadata.zig");
const PathMetadata = path_metadata.PathMetadata;
const PathInterface = path_metadata.PathInterface;

const gpa = sys.allocator;

pub const MAX_INFS = 3;
pub const MAX_HOPS = 64;
/// The size of the meta header of a SCION path.
pub const META_LEN = 4;
/// The length of the longest SCION path.
pub const MAX_PATH_LEN = META_LEN + MAX_INFS * INFO_LEN + MAX_HOPS * HOP_LEN;

/// The path types supported (the ones of the SCION header, `Path.path_type`).
pub const PathType = enum(u8) {
    empty = 0,
    scion = 1,
    _,
};

/// A SCION path. Owns `raw` and `metadata` (allocated with `sys.allocator`), `deinit` frees them.
///
/// Paths that a `PathCollection` holds are individually heap allocated (`*Path`): the pointer is the handle of the C
/// API (`struct scion_path *`) and stays valid until the path is removed from the collection.
pub const Path = struct {
    src: Ia,
    dst: Ia,
    /// The address of the border router the packets are sent to. Null for an empty path and for paths that were
    /// deserialized from a packet before the underlay of the packet is set.
    underlay_next_hop: ?SocketAddr = null,
    path_type: PathType,
    /// The raw SCION path header (empty for an empty path).
    raw: []u8 = &.{},
    /// The size of the buffer of `raw` if the path reuses the buffer for every packet that is received on it
    /// (`setRaw`). Otherwise 0, the buffer then has the length of `raw`.
    raw_capacity: usize = 0,
    metadata: ?PathMetadata = null,
    weight: u32 = 0,
    /// The monotonic time in nanoseconds at which an SCMP error reported the path as down, 0 if it was not.
    down_since: u64 = 0,
    /// Owned by `capi/path.zig`: the C layout of `metadata` for `scion_path_get_metadata`. Freed by `deinit` with
    /// `capi_cache_free`, cleared by `reverse`, not copied by `clone`.
    capi_cache: ?*anyopaque = null,
    capi_cache_free: ?*const fn (cache: *anyopaque) void = null,

    /// Creates a path that takes ownership of `raw` (a slice allocated with `sys.allocator` or empty), without
    /// metadata and without an underlay.
    pub fn init(src: Ia, dst: Ia, path_type: PathType, raw: []u8) Path {
        return .{ .src = src, .dst = dst, .path_type = path_type, .raw = raw };
    }

    /// The path between two hosts in the same AS.
    pub fn empty(ia: Ia) Path {
        return init(ia, ia, .empty, &.{});
    }

    /// A path without content whose buffer fits the longest SCION path, so that receiving packets on it (`setRaw`)
    /// does not allocate memory (`scion_path_create`).
    pub fn initReceiving(ia: Ia) Error!Path {
        var path = empty(ia);
        try path.reserveRaw(MAX_PATH_LEN);
        return path;
    }

    /// Frees `raw`, `metadata` and the cache of the C API.
    pub fn deinit(self: *Path) void {
        self.dropMetadata();
        const buffer = self.rawBuffer();
        if (buffer.len > 0) gpa.free(buffer);
        self.* = undefined;
    }

    fn rawBuffer(self: *const Path) []u8 {
        return if (self.raw_capacity > 0) self.raw.ptr[0..self.raw_capacity] else self.raw;
    }

    fn dropMetadata(self: *Path) void {
        if (self.metadata) |*m| m.deinit();
        self.metadata = null;
        if (self.capi_cache) |c| if (self.capi_cache_free) |f| f(c);
        self.capi_cache = null;
        self.capi_cache_free = null;
    }

    // Makes the buffer of the raw path large enough for a raw path of the length.
    fn reserveRaw(self: *Path, length: usize) Error!void {
        if (self.raw_capacity >= length) return;
        // The buffer fits the longest SCION path, so a path that packets are received on is not grown again
        const capacity = @max(length, MAX_PATH_LEN);
        const old = self.rawBuffer();
        const buffer = if (old.len > 0) try gpa.realloc(old, capacity) else try gpa.alloc(u8, capacity);
        self.raw = buffer[0..@min(self.raw.len, capacity)];
        self.raw_capacity = capacity;
    }

    /// Replaces the content of the path with a raw header, for example the one of the path that a packet was received
    /// on. The header is copied into the buffer of the path, which is reused, so memory is only allocated the first
    /// time. The metadata, the weight and the down state are reset; the underlay is kept.
    pub fn setRaw(self: *Path, src: Ia, dst: Ia, path_type: PathType, raw: []const u8) Error!void {
        if (raw.len > 0) {
            try self.reserveRaw(raw.len);
            self.raw = self.raw.ptr[0..raw.len];
            @memcpy(self.raw, raw);
        } else if (self.raw_capacity > 0) {
            self.raw = self.raw.ptr[0..0];
        } else {
            if (self.raw.len > 0) gpa.free(self.raw);
            self.raw = &.{};
        }
        self.src = src;
        self.dst = dst;
        self.path_type = path_type;
        self.dropMetadata();
        self.weight = 0;
        self.down_since = 0;
    }

    /// A deep copy (without the cache of the C API).
    pub fn clone(self: *const Path) Error!Path {
        const raw = if (self.raw.len > 0) try gpa.dupe(u8, self.raw) else self.raw;
        errdefer if (raw.len > 0) gpa.free(raw);
        var meta: ?PathMetadata = null;
        if (self.metadata) |*m| meta = try m.clone();
        return .{
            .src = self.src,
            .dst = self.dst,
            .underlay_next_hop = self.underlay_next_hop,
            .path_type = self.path_type,
            .raw = raw,
            .metadata = meta,
            .weight = self.weight,
            .down_since = self.down_since,
        };
    }

    /// The length of the path header in bytes.
    pub fn headerLen(self: *const Path) usize {
        return switch (self.path_type) {
            .scion => self.raw.len,
            else => 0,
        };
    }

    /// Reverses the path, which is needed to answer a packet: swaps `src` and `dst` and reverses the header; the
    /// metadata is dropped for SCION paths.
    pub fn reverse(self: *Path) Error!void {
        std.mem.swap(Ia, &self.src, &self.dst);
        switch (self.path_type) {
            .empty => {},
            .scion => {
                try rawReverse(self.raw);
                self.dropMetadata();
            },
            _ => return error.PathTypeInvalid,
        }
    }

    /// The number of ASes on the path (0 for an empty path or one without metadata).
    pub fn numHops(self: *const Path) usize {
        if (self.path_type == .empty) return 0;
        const meta = self.metadata orelse return 0;
        return meta.interfaces.len / 2 + 1;
    }

    /// Whether an SCMP error reported the path as down.
    pub fn isDown(self: *const Path) bool {
        return self.down_since != 0;
    }

    /// Two paths are the same if they use the same interfaces, whatever their expiry times and MAC fields are.
    pub fn isSame(self: *const Path, other: *const Path) bool {
        const a = self.metadata orelse return other.metadata == null and self.path_type == other.path_type;
        const b = other.metadata orelse return false;
        if (a.interfaces.len != b.interfaces.len) return false;
        for (a.interfaces, b.interfaces) |x, y| {
            if (!x.eql(y)) return false;
        }
        return true;
    }

    /// Sets the router alert flag of the hop field of the router of the interface with the given index on the path,
    /// counting the interfaces in the order the packet travels, and clears all other router alert flags.
    /// `error.PathTypeInvalid` if the path is not a SCION path.
    pub fn setRouterAlert(self: *Path, interface_index: usize) Error!void {
        if (self.path_type != .scion) return error.PathTypeInvalid;
        const header = try PathHeader.deserialize(self.raw);
        const found = try header.findRouterAlert(interface_index);
        // Only the hop field of the interface has an alert, the others lose theirs; the other flags stay
        const alerts = hop_field.FLAG_INGRESS_ROUTER_ALERT | hop_field.FLAG_EGRESS_ROUTER_ALERT;
        const hops = self.raw[META_LEN + header.num_infos * INFO_LEN ..];
        for (0..header.num_hops) |i| hops[i * HOP_LEN] &= ~alerts;
        hops[found.hop * HOP_LEN] |= found.flag;
    }

    /// The text of `scion_path_print` (`{f}`), for example "Hops: [1-ff00:0:110 1>2 1-ff00:0:111] MTU: 1400\n":
    /// "Hops: Empty Path\n" for an empty path and nothing for a SCION path without metadata (the path of a received
    /// packet).
    pub fn format(self: *const Path, w: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (self.path_type) {
            .empty => try w.writeAll("Hops: Empty Path\n"),
            .scion => if (self.metadata) |*meta| {
                try w.writeAll("Hops: [");
                try writeInterfaces(w, meta.interfaces);
                try w.print("] MTU: {d}\n", .{meta.mtu});
            },
            _ => {},
        }
    }
};

/// "<IA> <out>><in> <IA> <out>>...<in> <IA>": the ASes of a path with the interfaces between them.
fn writeInterfaces(w: *std.Io.Writer, interfaces: []const PathInterface) std.Io.Writer.Error!void {
    if (interfaces.len == 0) return;
    // The first AS
    try w.print("{f} {d}>", .{ interfaces[0].ia, interfaces[0].id });
    // The ASes in between
    for (0..(interfaces.len -| 2) / 2) |i| {
        const in_intf = interfaces[i * 2 + 1];
        const out_intf = interfaces[i * 2 + 2];
        try w.print("{d} {f} {d}>", .{ in_intf.id, in_intf.ia, out_intf.id });
    }
    // The last AS
    const last = interfaces[interfaces.len - 1];
    try w.print("{d} {f}", .{ last.id, last.ia });
}

/// The meta header of a SCION path.
///
///      0                   1                   2                   3
///      0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
///     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///     | C |  CurrHF   |    RSV    |  Seg0Len  |  Seg1Len  |  Seg2Len  |
///     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
pub const MetaHdr = struct {
    curr_inf: u8 = 0,
    curr_hf: u8 = 0,
    seg_len: [3]u8 = .{ 0, 0, 0 },

    /// Writes the first `META_LEN` bytes of `buf`.
    pub fn serialize(self: MetaHdr, buf: []u8) void {
        std.debug.assert(buf.len >= META_LEN);
        var line: u32 = (@as(u32, self.curr_inf & 0x3) << 30) | (@as(u32, self.curr_hf & 0x3f) << 24);
        line |= @as(u32, self.seg_len[0] & 0x3f) << 12;
        line |= @as(u32, self.seg_len[1] & 0x3f) << 6;
        line |= @as(u32, self.seg_len[2] & 0x3f);
        std.mem.writeInt(u32, buf[0..4], line, .big);
    }

    /// Reads the first `META_LEN` bytes of `buf`.
    pub fn deserialize(buf: []const u8) MetaHdr {
        std.debug.assert(buf.len >= META_LEN);
        const line = std.mem.readInt(u32, buf[0..4], .big);
        return .{
            .curr_inf = @intCast(line >> 30),
            .curr_hf = @intCast((line >> 24) & 0x3f),
            .seg_len = .{
                @intCast((line >> 12) & 0x3f),
                @intCast((line >> 6) & 0x3f),
                @intCast(line & 0x3f),
            },
        };
    }
};

/// A decoded SCION path header.
pub const PathHeader = struct {
    meta: MetaHdr = .{},
    info_buf: [MAX_INFS]InfoField = @splat(.{}),
    num_infos: usize = 0,
    hop_buf: [MAX_HOPS]HopField = @splat(.{}),
    num_hops: usize = 0,

    pub fn infoFields(self: *const PathHeader) []const InfoField {
        return self.info_buf[0..self.num_infos];
    }

    pub fn hopFields(self: *const PathHeader) []const HopField {
        return self.hop_buf[0..self.num_hops];
    }

    pub fn serializedLen(self: *const PathHeader) usize {
        return META_LEN + self.num_infos * INFO_LEN + self.num_hops * HOP_LEN;
    }

    /// Writes the header into `buf` (at least `serializedLen()` bytes).
    pub fn serializeInto(self: *const PathHeader, buf: []u8) void {
        std.debug.assert(buf.len >= self.serializedLen());
        self.meta.serialize(buf);
        var offset: usize = META_LEN;
        for (self.infoFields()) |info| {
            info.serialize(buf[offset..]);
            offset += INFO_LEN;
        }
        for (self.hopFields()) |hop| {
            hop.serialize(buf[offset..]);
            offset += HOP_LEN;
        }
    }

    /// Decodes a raw path header: `error.NotEnoughData`, `error.MetaHdrInvalid` for an invalid header (also one with
    /// more than `MAX_HOPS` hop fields). Bytes after the header are ignored.
    pub fn deserialize(buf: []const u8) Error!PathHeader {
        if (buf.len < META_LEN) return error.NotEnoughData;
        var h: PathHeader = .{ .meta = MetaHdr.deserialize(buf) };

        var num_inf: usize = 0;
        var num_hf: usize = 0;
        var i: usize = 3;
        while (i > 0) {
            i -= 1;
            if (h.meta.seg_len[i] == 0 and num_inf > 0) return error.MetaHdrInvalid;
            if (h.meta.seg_len[i] > 0 and num_inf == 0) num_inf = i + 1;
            num_hf += h.meta.seg_len[i];
        }
        if (buf.len < META_LEN + num_inf * INFO_LEN + num_hf * HOP_LEN) return error.NotEnoughData;
        if (num_hf > MAX_HOPS) return error.MetaHdrInvalid;

        var offset: usize = META_LEN;
        for (0..num_inf) |k| {
            h.info_buf[k] = InfoField.deserialize(buf[offset..]);
            offset += INFO_LEN;
        }
        for (0..num_hf) |k| {
            h.hop_buf[k] = HopField.deserialize(buf[offset..]);
            offset += HOP_LEN;
        }
        h.num_infos = num_inf;
        h.num_hops = num_hf;
        return h;
    }

    /// Reverses the header in place (as `scion_path_reverse` does for the raw path).
    pub fn reverse(self: *PathHeader) void {
        std.mem.reverse(InfoField, self.info_buf[0..self.num_infos]);
        switch (self.num_infos) {
            3 => std.mem.swap(u8, &self.meta.seg_len[0], &self.meta.seg_len[2]),
            2 => std.mem.swap(u8, &self.meta.seg_len[0], &self.meta.seg_len[1]),
            else => {},
        }
        for (self.info_buf[0..self.num_infos]) |*info| info.cons_dir = !info.cons_dir;
        std.mem.reverse(HopField, self.hop_buf[0..self.num_hops]);

        // We don't simply reset to 0, as it might not be 0 if we are not the last hop in the path.
        self.meta.curr_inf = @as(u8, @intCast(self.num_infos)) -% self.meta.curr_inf -% 1;
        self.meta.curr_hf = @as(u8, @intCast(self.num_hops)) -% self.meta.curr_hf -% 1;
    }

    /// The hop field (its index) and the router alert flag that `Path.setRouterAlert` sets for an interface.
    pub fn findRouterAlert(self: *const PathHeader, interface_index: usize) Error!struct { hop: usize, flag: u8 } {
        // The hop fields are in the order the packet travels, also in a segment that is not traversed in its
        // construction direction. Count the interfaces in that order, like the path metadata does.
        var index: usize = 0;
        var first_hop: usize = 0;
        var segment: usize = 0;
        while (segment < self.num_infos) : (segment += 1) {
            const info = self.info_buf[segment];
            const segment_len: usize = self.meta.seg_len[segment];
            const has_next_segment = segment + 1 < self.num_infos;

            var i: usize = 0;
            while (i < segment_len) : (i += 1) {
                const hop = self.hop_buf[first_hop + i];
                var arrival_used = arrivalInterface(info, hop) != 0;
                var departure_used = departureInterface(info, hop) != 0;

                if (i == 0 and segment > 0) {
                    const last_info = self.info_buf[segment - 1];
                    const last_hop = self.hop_buf[first_hop - 1];
                    if (isShortcut(last_info, last_hop, info, hop)) arrival_used = false;
                }
                if (i + 1 == segment_len and has_next_segment) {
                    const next_info = self.info_buf[segment + 1];
                    const next_hop = self.hop_buf[first_hop + segment_len];
                    if (isShortcut(info, hop, next_info, next_hop)) departure_used = false;
                }

                // The ingress flag is for the router of the construction ingress interface, the egress flag for
                // the router of the construction egress interface.
                if (arrival_used) {
                    if (index == interface_index) return .{
                        .hop = first_hop + i,
                        .flag = if (info.cons_dir) hop_field.FLAG_INGRESS_ROUTER_ALERT else hop_field.FLAG_EGRESS_ROUTER_ALERT,
                    };
                    index += 1;
                }
                if (departure_used) {
                    if (index == interface_index) return .{
                        .hop = first_hop + i,
                        .flag = if (info.cons_dir) hop_field.FLAG_EGRESS_ROUTER_ALERT else hop_field.FLAG_INGRESS_ROUTER_ALERT,
                    };
                    index += 1;
                }
            }
            first_hop += segment_len;
        }

        return error.IndexOutOfRange;
    }
};

/// Reverses a raw SCION path header in place, without decoding its fields (the flags that the library does not know
/// stay). An empty header (an empty path) is left as it is.
pub fn rawReverse(raw: []u8) Error!void {
    if (raw.len == 0) return;
    if (raw.len < META_LEN) return error.NotEnoughData;
    var meta = MetaHdr.deserialize(raw);

    // Calculate num_inf and num_hf
    var num_inf: usize = 0;
    var num_hf: usize = 0;
    var i: usize = 3;
    while (i > 0) {
        i -= 1;
        if (meta.seg_len[i] == 0 and num_inf > 0) return error.MetaHdrInvalid;
        if (meta.seg_len[i] > 0 and num_inf == 0) num_inf = i + 1;
        num_hf += meta.seg_len[i];
    }
    if (raw.len < META_LEN + num_inf * INFO_LEN + num_hf * HOP_LEN) return error.NotEnoughData;

    const infos = raw[META_LEN..][0 .. num_inf * INFO_LEN];
    const hops = raw[META_LEN + infos.len ..][0 .. num_hf * HOP_LEN];

    // reverse cons dir flag
    for (0..num_inf) |k| infos[k * INFO_LEN] ^= info_field.FLAG_CONS_DIR;

    // reverse info fields
    reverseFields(infos, INFO_LEN);
    switch (num_inf) {
        3 => std.mem.swap(u8, &meta.seg_len[0], &meta.seg_len[2]),
        2 => std.mem.swap(u8, &meta.seg_len[0], &meta.seg_len[1]),
        else => {},
    }

    // reverse hop fields
    reverseFields(hops, HOP_LEN);

    // We don't simply reset to 0, as it might not be 0 if we are not the last hop in the path.
    meta.curr_inf = @as(u8, @intCast(num_inf)) -% meta.curr_inf -% 1;
    meta.curr_hf = @as(u8, @intCast(num_hf)) -% meta.curr_hf -% 1;
    meta.serialize(raw);
}

// Reverses the order of the fields of a length in a buffer.
fn reverseFields(fields: []u8, len: usize) void {
    const n = fields.len / len;
    for (0..n / 2) |k| {
        var tmp: [HOP_LEN]u8 = undefined;
        const a = fields[k * len ..][0..len];
        const b = fields[(n - 1 - k) * len ..][0..len];
        @memcpy(tmp[0..len], a);
        @memcpy(a, b);
        @memcpy(b, tmp[0..len]);
    }
}

// The interface a packet enters the AS on, in the direction of travel. The interfaces of a hop field are named after
// the construction direction, so which one it is depends on the direction the segment is traversed in.
fn arrivalInterface(info: InfoField, hop: HopField) u16 {
    return if (info.cons_dir) hop.cons_ingress else hop.cons_egress;
}

// The interface a packet leaves the AS on, in the direction of travel.
fn departureInterface(info: InfoField, hop: HopField) u16 {
    return if (info.cons_dir) hop.cons_egress else hop.cons_ingress;
}

// Determines whether two consecutive segments are joined at a shortcut, that is, whether the packet turns around in an
// AS without going through its core. The two hop fields of that AS then carry an interface towards the parent AS that
// is not used. Hop fields of a peering link are not affected.
fn isShortcut(info: InfoField, last_hop: HopField, next_info: InfoField, next_hop: HopField) bool {
    return !info.peer and departureInterface(info, last_hop) != 0 and arrivalInterface(next_info, next_hop) != 0;
}

// ---------------------------------------------------------------------------------------------------------------
// Tests (the ones of csnet's test_path.c)

// Path from AS 221 to AS 121 in the test topology
const PATH_221_121 = [100]u8{
    0x00, 0x00, 0x20, 0x82, 0x00, 0x00, 0x36, 0x72, 0x67, 0x37, 0x5e, 0xfc, 0x00, 0x00, 0x6d, 0x1d, 0x67, 0x37,
    0x5e, 0xb3, 0x01, 0x00, 0xf9, 0x5f, 0x67, 0x37, 0x5e, 0xae, 0x00, 0x3f, 0x00, 0x02, 0x00, 0x00, 0x87, 0x2d,
    0x92, 0x63, 0xd1, 0x97, 0x00, 0x3f, 0x00, 0x00, 0x01, 0xf4, 0xae, 0xe2, 0x32, 0xfe, 0xe4, 0xdf, 0x00, 0x3f,
    0x01, 0xf6, 0x00, 0x00, 0x31, 0x76, 0xc2, 0x99, 0x18, 0xf2, 0x00, 0x3f, 0x00, 0x00, 0x00, 0x03, 0xe1, 0x00,
    0x16, 0xdf, 0xd5, 0x4b, 0x00, 0x3f, 0x00, 0x00, 0x00, 0x04, 0x25, 0x66, 0x37, 0x02, 0x8d, 0xda, 0x00, 0x3f,
    0x00, 0x03, 0x00, 0x00, 0x2c, 0xad, 0xf3, 0x51, 0xb8, 0xbd,
};

fn testHop(ingress: u16, egress: u16, mac: [6]u8) HopField {
    return .{ .exp_time = 63, .cons_ingress = ingress, .cons_egress = egress, .mac = mac };
}

fn testInfo(cons_dir: bool, seg_id: u16, timestamp: u32) InfoField {
    return .{ .cons_dir = cons_dir, .seg_id = seg_id, .timestamp = timestamp };
}

fn header221to121() PathHeader {
    var h: PathHeader = .{ .meta = .{ .seg_len = .{ 2, 2, 2 } } };
    h.info_buf[0] = testInfo(false, 0x3672, 0x67375efc);
    h.info_buf[1] = testInfo(false, 0x6d1d, 0x67375eb3);
    h.info_buf[2] = testInfo(true, 0xf95f, 0x67375eae);
    h.num_infos = 3;
    h.hop_buf[0] = testHop(2, 0, .{ 0x87, 0x2d, 0x92, 0x63, 0xd1, 0x97 });
    h.hop_buf[1] = testHop(0, 500, .{ 0xae, 0xe2, 0x32, 0xfe, 0xe4, 0xdf });
    h.hop_buf[2] = testHop(502, 0, .{ 0x31, 0x76, 0xc2, 0x99, 0x18, 0xf2 });
    h.hop_buf[3] = testHop(0, 3, .{ 0xe1, 0x00, 0x16, 0xdf, 0xd5, 0x4b });
    h.hop_buf[4] = testHop(0, 4, .{ 0x25, 0x66, 0x37, 0x02, 0x8d, 0xda });
    h.hop_buf[5] = testHop(3, 0, .{ 0x2c, 0xad, 0xf3, 0x51, 0xb8, 0xbd });
    h.num_hops = 6;
    return h;
}

test "init_raw_path" {
    const h = header221to121();
    try std.testing.expectEqual(@as(usize, 100), h.serializedLen());
    var buf: [100]u8 = undefined;
    h.serializeInto(&buf);
    try std.testing.expectEqualSlices(u8, &PATH_221_121, &buf);
}

test "reverse_path" {
    // Path from AS 222 to AS 133
    var raw = [_]u8{
        0x8a, 0x00, 0x31, 0x04, 0x00, 0x00, 0xbc, 0xa0, 0x67, 0x3c, 0x94, 0x2c, 0x00, 0x00, 0x1d, 0x45, 0x67,
        0x3c, 0x94, 0x2a, 0x01, 0x00, 0xa8, 0x81, 0x67, 0x3c, 0x94, 0x24, 0x00, 0x3f, 0x01, 0x2d, 0x00, 0x00,
        0x52, 0xec, 0x27, 0xb3, 0x93, 0x97, 0x00, 0x3f, 0x00, 0x07, 0x00, 0x04, 0x1c, 0xe0, 0xb5, 0xd5, 0x20,
        0xe0, 0x00, 0x3f, 0x00, 0x00, 0x01, 0xc3, 0xb4, 0xf1, 0xbd, 0xd5, 0xf7, 0xa7, 0x00, 0x3f, 0x01, 0xc2,
        0x00, 0x00, 0x27, 0xdb, 0xf5, 0xaa, 0xc9, 0x74, 0x00, 0x3f, 0x01, 0xf6, 0x01, 0xf7, 0x8b, 0xf1, 0x12,
        0x69, 0xa4, 0xd1, 0x00, 0x3f, 0x00, 0x01, 0x00, 0x03, 0xc9, 0x98, 0x08, 0x95, 0xd8, 0x17, 0x00, 0x3f,
        0x00, 0x00, 0x00, 0x69, 0x4c, 0x02, 0x3b, 0xd3, 0x7b, 0xc3, 0x00, 0x3f, 0x00, 0x00, 0x00, 0x6f, 0x3d,
        0x29, 0x57, 0xdd, 0xce, 0x40, 0x00, 0x3f, 0x01, 0xdf, 0x01, 0xde, 0x90, 0x83, 0x9b, 0xd1, 0x33, 0x97,
        0x00, 0x3f, 0x00, 0x02, 0x00, 0x01, 0x02, 0x15, 0xf3, 0x9f, 0x69, 0x22, 0x00, 0x3f, 0x00, 0x02, 0x00,
        0x00, 0x7b, 0x26, 0x93, 0x71, 0x4f, 0x5b,
    };
    // Path reversed by Go code, now from AS 133 to AS 222
    const expected = [_]u8{
        0x00, 0x00, 0x41, 0x03, 0x00, 0x00, 0xa8, 0x81, 0x67, 0x3c, 0x94, 0x24, 0x01, 0x00, 0x1d, 0x45, 0x67,
        0x3c, 0x94, 0x2a, 0x01, 0x00, 0xbc, 0xa0, 0x67, 0x3c, 0x94, 0x2c, 0x00, 0x3f, 0x00, 0x02, 0x00, 0x00,
        0x7b, 0x26, 0x93, 0x71, 0x4f, 0x5b, 0x00, 0x3f, 0x00, 0x02, 0x00, 0x01, 0x02, 0x15, 0xf3, 0x9f, 0x69,
        0x22, 0x00, 0x3f, 0x01, 0xdf, 0x01, 0xde, 0x90, 0x83, 0x9b, 0xd1, 0x33, 0x97, 0x00, 0x3f, 0x00, 0x00,
        0x00, 0x6f, 0x3d, 0x29, 0x57, 0xdd, 0xce, 0x40, 0x00, 0x3f, 0x00, 0x00, 0x00, 0x69, 0x4c, 0x02, 0x3b,
        0xd3, 0x7b, 0xc3, 0x00, 0x3f, 0x00, 0x01, 0x00, 0x03, 0xc9, 0x98, 0x08, 0x95, 0xd8, 0x17, 0x00, 0x3f,
        0x01, 0xf6, 0x01, 0xf7, 0x8b, 0xf1, 0x12, 0x69, 0xa4, 0xd1, 0x00, 0x3f, 0x01, 0xc2, 0x00, 0x00, 0x27,
        0xdb, 0xf5, 0xaa, 0xc9, 0x74, 0x00, 0x3f, 0x00, 0x00, 0x01, 0xc3, 0xb4, 0xf1, 0xbd, 0xd5, 0xf7, 0xa7,
        0x00, 0x3f, 0x00, 0x07, 0x00, 0x04, 0x1c, 0xe0, 0xb5, 0xd5, 0x20, 0xe0, 0x00, 0x3f, 0x01, 0x2d, 0x00,
        0x00, 0x52, 0xec, 0x27, 0xb3, 0x93, 0x97,
    };
    try rawReverse(&raw);
    try std.testing.expectEqualSlices(u8, &expected, &raw);
}

test "serialize_meta_hdr" {
    const hdr: MetaHdr = .{ .curr_inf = 2, .curr_hf = 7, .seg_len = .{ 3, 3, 4 } };
    var buf: [4]u8 = undefined;
    hdr.serialize(&buf);
    try std.testing.expectEqualSlices(u8, &.{ 0x87, 0x00, 0x30, 0xc4 }, &buf);
}

test "deserialize_meta_hdr" {
    const hdr = MetaHdr.deserialize(&.{ 0x87, 0x00, 0x30, 0xc4 });
    try std.testing.expectEqual(@as(u8, 2), hdr.curr_inf);
    try std.testing.expectEqual(@as(u8, 7), hdr.curr_hf);
    try std.testing.expectEqualSlices(u8, &.{ 3, 3, 4 }, &hdr.seg_len);
}

test "serialize_path" {
    var buf: [100]u8 = @splat(0);
    header221to121().serializeInto(&buf);
    try std.testing.expectEqualSlices(u8, &PATH_221_121, &buf);
}

test "deserialize_path" {
    var buf = PATH_221_121;
    buf[0] = 0x85;
    buf[6] = 0x98;
    buf[7] = 0x90;
    buf[14] = 0x8c;
    buf[22] = 0xdc;
    buf[23] = 0x39;
    const h = try PathHeader.deserialize(&buf);
    try std.testing.expectEqual(@as(u8, 2), h.meta.curr_inf);
    try std.testing.expectEqual(@as(u8, 5), h.meta.curr_hf);
    try std.testing.expectEqualSlices(u8, &.{ 2, 2, 2 }, &h.meta.seg_len);
    try std.testing.expectEqual(@as(usize, 3), h.infoFields().len);
    try std.testing.expectEqual(@as(usize, 6), h.hopFields().len);
    try std.testing.expectEqual(testInfo(false, 0x9890, 0x67375efc), h.infoFields()[0]);
    try std.testing.expectEqual(testInfo(false, 0x8c1d, 0x67375eb3), h.infoFields()[1]);
    try std.testing.expectEqual(testInfo(true, 0xdc39, 0x67375eae), h.infoFields()[2]);
    const expected = header221to121();
    try std.testing.expectEqualSlices(HopField, expected.hopFields(), h.hopFields());
}

// A raw path that is shorter than its meta header claims (e.g. one taken from a malformed packet) must be rejected
// instead of being read past its end.
fn expectReverseRejectsRawPath(hdr: MetaHdr, raw_length: usize) !void {
    const raw = try std.testing.allocator.alloc(u8, raw_length);
    defer std.testing.allocator.free(raw);
    @memset(raw, 0);
    if (raw_length >= META_LEN) hdr.serialize(raw);
    // The path does not own raw here, it is not deinitialized
    var path = Path.init(Ia.fromRaw(0), Ia.fromRaw(0), .scion, raw);
    try std.testing.expectError(error.NotEnoughData, path.reverse());
}

test "reverse_path_shorter_than_meta_hdr" {
    try expectReverseRejectsRawPath(.{}, META_LEN - 1);
}

test "reverse_path_missing_info_fields" {
    // One segment with two hop fields, but only the meta header is present.
    try expectReverseRejectsRawPath(.{ .seg_len = .{ 2, 0, 0 } }, META_LEN);
}

test "reverse_path_missing_hop_fields" {
    // One segment with two hop fields, but the second hop field is cut short.
    try expectReverseRejectsRawPath(.{ .seg_len = .{ 2, 0, 0 } }, META_LEN + INFO_LEN + 2 * HOP_LEN - 1);
}

test "meta_hdr_init" {
    const hdr: MetaHdr = .{};
    try std.testing.expectEqual(@as(u8, 0), hdr.curr_inf);
    try std.testing.expectEqual(@as(u8, 0), hdr.curr_hf);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0 }, &hdr.seg_len);
}

test "meta_hdr_round_trip_extremes" {
    const hdr: MetaHdr = .{ .curr_inf = 3, .curr_hf = 63, .seg_len = .{ 63, 63, 63 } };
    var buf: [META_LEN]u8 = undefined;
    hdr.serialize(&buf);
    try std.testing.expectEqual(hdr, MetaHdr.deserialize(&buf));
}

// A segment can only be empty if no segment follows it.
test "deserialize_path_inconsistent_segment_lengths" {
    var buf: [META_LEN]u8 = undefined;
    (MetaHdr{ .seg_len = .{ 1, 0, 2 } }).serialize(&buf);
    try std.testing.expectError(error.MetaHdrInvalid, PathHeader.deserialize(&buf));
}

test "deserialize_path_too_many_hops" {
    // 3 segments of 63 hop fields: more than MAX_HOPS
    var buf: [META_LEN + 3 * INFO_LEN + 189 * HOP_LEN]u8 = @splat(0);
    (MetaHdr{ .seg_len = .{ 63, 63, 63 } }).serialize(&buf);
    try std.testing.expectError(error.MetaHdrInvalid, PathHeader.deserialize(&buf));
}

test "path_get_numhops" {
    const empty = Path.empty(Ia.fromRaw(1));
    try std.testing.expectEqual(@as(usize, 0), empty.numHops());

    var path = Path.init(Ia.fromRaw(1), Ia.fromRaw(2), .scion, &.{});
    var interfaces: [6]PathInterface = @splat(.{ .id = 1, .ia = Ia.fromRaw(1) });
    path.metadata = .{ .interfaces = &interfaces };
    try std.testing.expectEqual(@as(usize, 4), path.numHops());
    path.metadata = null;
    try std.testing.expectEqual(@as(usize, 0), path.numHops());
}

test "reverse_empty_path" {
    var path = Path.init(Ia.fromRaw(1), Ia.fromRaw(2), .empty, &.{});
    try path.reverse();
    try std.testing.expectEqual(Ia.fromRaw(2), path.src);
    try std.testing.expectEqual(Ia.fromRaw(1), path.dst);
}

test "reverse_unknown_path_type" {
    var path = Path.init(Ia.fromRaw(0), Ia.fromRaw(0), @enumFromInt(5), &.{});
    try std.testing.expectError(error.PathTypeInvalid, path.reverse());
}

test "reverse_scion_path_swaps_and_drops_metadata" {
    var path = Path.init(Ia.fromRaw(1), Ia.fromRaw(2), .scion, try gpa.dupe(u8, &PATH_221_121));
    defer path.deinit();
    path.metadata = .{};
    try path.reverse();
    try std.testing.expectEqual(Ia.fromRaw(2), path.src);
    try std.testing.expectEqual(Ia.fromRaw(1), path.dst);
    try std.testing.expect(path.metadata == null);
    try path.reverse();
    // curr_inf/curr_hf of the original are 0, reversing twice restores it
    try std.testing.expectEqualSlices(u8, &PATH_221_121, path.raw);
}

test "clone" {
    var path = Path.init(Ia.fromRaw(1), Ia.fromRaw(2), .scion, try gpa.dupe(u8, &PATH_221_121));
    defer path.deinit();
    path.weight = 7;
    path.down_since = 9;
    path.underlay_next_hop = .{ .ip = .{ .v4 = .{ 127, 0, 0, 1 } }, .port = 30001 };
    path.metadata = .{ .mtu = 1400, .interfaces = try gpa.dupe(PathInterface, &.{ .{ .id = 1, .ia = Ia.fromRaw(1) }, .{ .id = 2, .ia = Ia.fromRaw(2) } }) };
    var copy = try path.clone();
    defer copy.deinit();
    try std.testing.expect(copy.raw.ptr != path.raw.ptr);
    try std.testing.expectEqualSlices(u8, path.raw, copy.raw);
    try std.testing.expect(copy.isSame(&path));
    try std.testing.expectEqual(@as(u32, 1400), copy.metadata.?.mtu);
    try std.testing.expectEqual(@as(u32, 7), copy.weight);
    try std.testing.expectEqual(@as(u64, 9), copy.down_since);
    try std.testing.expect(copy.isDown());
    try std.testing.expect(copy.underlay_next_hop.?.eql(path.underlay_next_hop.?));
}

const Segment = struct { cons_dir: bool, peer: bool, hops: u8 };

fn buildPath(segments: []const Segment, hops: []const [2]u16) !Path {
    var h: PathHeader = .{};
    for (segments, 0..) |seg, i| {
        h.info_buf[i] = .{ .cons_dir = seg.cons_dir, .peer = seg.peer };
        h.meta.seg_len[i] = seg.hops;
    }
    h.num_infos = segments.len;
    for (hops, 0..) |ie, i| h.hop_buf[i] = testHop(ie[0], ie[1], @splat(0));
    h.num_hops = hops.len;
    const raw = try gpa.alloc(u8, h.serializedLen());
    h.serializeInto(raw);
    return Path.init(Ia.fromRaw(0), Ia.fromRaw(0), .scion, raw);
}

// Asserts that exactly one router alert flag is set, in the given hop field.
fn expectRouterAlert(path: *const Path, hops_len: usize, alert_hop: usize, alert_ingress: bool) !void {
    const h = try PathHeader.deserialize(path.raw);
    try std.testing.expectEqual(hops_len, h.hopFields().len);
    for (h.hopFields(), 0..) |hf, i| {
        try std.testing.expectEqual(i == alert_hop and alert_ingress, hf.ingress_router_alert);
        try std.testing.expectEqual(i == alert_hop and !alert_ingress, hf.egress_router_alert);
    }
}

// Sets the router alert for every interface of a path in turn and checks which hop field gets the flag.
fn expectRouterAlerts(segments: []const Segment, hops: []const [2]u16, expected: []const struct { usize, bool }) !void {
    var path = try buildPath(segments, hops);
    defer path.deinit();
    // All flags are set on the same path, a flag set earlier must be cleared.
    for (expected, 0..) |e, i| {
        try path.setRouterAlert(i);
        try expectRouterAlert(&path, hops.len, e[0], e[1]);
    }
    // An unknown interface leaves the path as it is.
    const before = try std.testing.allocator.dupe(u8, path.raw);
    defer std.testing.allocator.free(before);
    try std.testing.expectError(error.IndexOutOfRange, path.setRouterAlert(expected.len));
    try std.testing.expectEqualSlices(u8, before, path.raw);
}

test "router_alert_up_segment" {
    // Travel order is the stored order. The source AS is the last AS of the segment in construction direction.
    try expectRouterAlerts(
        &.{.{ .cons_dir = false, .peer = false, .hops = 3 }},
        &.{ .{ 11, 0 }, .{ 21, 22 }, .{ 0, 31 } },
        &.{ .{ 0, true }, .{ 1, false }, .{ 1, true }, .{ 2, false } },
    );
}

test "router_alert_down_segment" {
    try expectRouterAlerts(
        &.{.{ .cons_dir = true, .peer = false, .hops = 3 }},
        &.{ .{ 0, 41 }, .{ 42, 43 }, .{ 44, 0 } },
        &.{ .{ 0, false }, .{ 1, true }, .{ 1, false }, .{ 2, true } },
    );
}

test "router_alert_up_core_down_segments" {
    try expectRouterAlerts(
        &.{
            .{ .cons_dir = false, .peer = false, .hops = 2 },
            .{ .cons_dir = false, .peer = false, .hops = 2 },
            .{ .cons_dir = true, .peer = false, .hops = 2 },
        },
        &.{ .{ 11, 0 }, .{ 0, 12 }, .{ 21, 0 }, .{ 0, 22 }, .{ 0, 31 }, .{ 32, 0 } },
        &.{ .{ 0, true }, .{ 1, false }, .{ 2, true }, .{ 3, false }, .{ 4, false }, .{ 5, true } },
    );
}

test "router_alert_shortcut" {
    // The AS where the segments meet does not use the interfaces that lead to its parent, 12 and 14.
    try expectRouterAlerts(
        &.{ .{ .cons_dir = false, .peer = false, .hops = 2 }, .{ .cons_dir = true, .peer = false, .hops = 2 } },
        &.{ .{ 11, 0 }, .{ 12, 13 }, .{ 14, 15 }, .{ 16, 0 } },
        &.{ .{ 0, true }, .{ 1, false }, .{ 2, false }, .{ 3, true } },
    );
}

test "router_alert_peering" {
    // A peering link is used, so all interfaces of the hop fields where the segments meet are used.
    try expectRouterAlerts(
        &.{ .{ .cons_dir = false, .peer = true, .hops = 2 }, .{ .cons_dir = true, .peer = true, .hops = 2 } },
        &.{ .{ 11, 0 }, .{ 51, 52 }, .{ 53, 54 }, .{ 55, 0 } },
        &.{ .{ 0, true }, .{ 1, false }, .{ 1, true }, .{ 2, true }, .{ 2, false }, .{ 3, true } },
    );
}

test "router_alert_empty_path" {
    var path = Path.empty(Ia.fromRaw(1));
    try std.testing.expectError(error.PathTypeInvalid, path.setRouterAlert(0));
}

test "is_same_compares_interfaces" {
    var ifs1 = [_]PathInterface{ .{ .id = 1, .ia = Ia.fromRaw(1) }, .{ .id = 2, .ia = Ia.fromRaw(1) } };
    var ifs2 = [_]PathInterface{ .{ .id = 1, .ia = Ia.fromRaw(1) }, .{ .id = 3, .ia = Ia.fromRaw(1) } };
    var a = Path.init(Ia.fromRaw(1), Ia.fromRaw(2), .scion, &.{});
    var b = Path.init(Ia.fromRaw(1), Ia.fromRaw(2), .scion, &.{});
    a.metadata = .{ .interfaces = &ifs1 };
    b.metadata = .{ .interfaces = &ifs1 };
    try std.testing.expect(a.isSame(&b));
    b.metadata = .{ .interfaces = &ifs2 };
    try std.testing.expect(!a.isSame(&b));
    b.metadata = .{ .interfaces = ifs1[0..1] };
    try std.testing.expect(!a.isSame(&b));
    b.metadata = null;
    try std.testing.expect(!a.isSame(&b));
    a.metadata = null;
    try std.testing.expect(a.isSame(&b));
    b.path_type = .empty;
    try std.testing.expect(!a.isSame(&b));
}

// A path that packets are received on keeps its buffer, also when an empty path is received in between.
test "set_raw_reuses_the_buffer" {
    var path = try Path.initReceiving(Ia.fromRaw(0));
    defer path.deinit();
    const buffer = path.raw.ptr;

    const longer = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
    try path.setRaw(Ia.fromRaw(1), Ia.fromRaw(2), .scion, &longer);
    try std.testing.expectEqual(buffer, path.raw.ptr);

    try path.setRaw(Ia.fromRaw(2), Ia.fromRaw(1), .empty, &.{});
    try std.testing.expectEqual(PathType.empty, path.path_type);
    try std.testing.expectEqual(@as(usize, 0), path.raw.len);

    const shorter = [_]u8{ 9, 10, 11, 12 };
    try path.setRaw(Ia.fromRaw(3), Ia.fromRaw(4), .scion, &shorter);
    try std.testing.expectEqual(buffer, path.raw.ptr);
    try std.testing.expectEqualSlices(u8, &shorter, path.raw);
    try std.testing.expectEqual(Ia.fromRaw(3), path.src);
    try std.testing.expectEqual(Ia.fromRaw(4), path.dst);
    try std.testing.expectEqual(PathType.scion, path.path_type);
}

// Nothing of the previous path is kept, and the buffer grows for a path longer than any SCION path.
test "set_raw_replaces_the_content" {
    var path = try Path.initReceiving(Ia.fromRaw(0));
    defer path.deinit();
    path.metadata = .{};
    path.weight = 7;
    path.down_since = 8;

    var raw: [1000]u8 = @splat(0xab);
    try path.setRaw(Ia.fromRaw(1), Ia.fromRaw(2), .scion, &raw);

    try std.testing.expect(path.metadata == null);
    try std.testing.expectEqual(@as(u32, 0), path.weight);
    try std.testing.expectEqual(@as(u64, 0), path.down_since);
    try std.testing.expectEqualSlices(u8, &raw, path.raw);
}

// Reversing in place keeps the flags that the library does not know, and the router alert only changes its flags.
test "reverse_and_router_alert_keep_unknown_flags" {
    var raw = PATH_221_121;
    raw[META_LEN] |= 0x80; // an unknown flag of the first info field
    const first_hop = META_LEN + 3 * INFO_LEN;
    raw[first_hop] |= 0x40; // an unknown flag of the first hop field
    try rawReverse(&raw);
    try std.testing.expect(raw[META_LEN + 2 * INFO_LEN] & 0x80 != 0);
    try std.testing.expect(raw[first_hop + 5 * HOP_LEN] & 0x40 != 0);
    try rawReverse(&raw);
    var path = Path.init(Ia.fromRaw(0), Ia.fromRaw(0), .scion, &raw);
    try path.setRouterAlert(0);
    try std.testing.expectEqual(@as(u8, 0x40 | hop_field.FLAG_INGRESS_ROUTER_ALERT), raw[first_hop]);
}
