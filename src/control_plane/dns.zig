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

//! DNS for the bootstrapper: the messages and the system resolver (`sys.dns.resQuery`). Not built on the ESP32.

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;

comptime {
    if (!sys.has_dns) @compileError("no DNS on this platform");
}

const gpa = sys.allocator;

/// DNS record types
pub const TYPE_A: u16 = 1;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SRV: u16 = 33;
pub const TYPE_NAPTR: u16 = 35;

/// The class of the queries: Internet.
const CLASS_IN = 1;

/// Something that answers DNS queries (class IN) with the raw response message; replaceable in tests.
pub const Dns = struct {
    ctx: ?*anyopaque = null,
    /// Returns the response message allocated with `sys.allocator`, or null.
    query_fn: *const fn (ctx: ?*anyopaque, name: []const u8, rtype: u16) ?[]u8,

    pub fn query(self: Dns, name: []const u8, rtype: u16) ?[]u8 {
        return self.query_fn(self.ctx, name, rtype);
    }
};

fn systemQuery(_: ?*anyopaque, name: []const u8, rtype: u16) ?[]u8 {
    var name_buf: [256:0]u8 = undefined;
    if (name.len >= name_buf.len) return null;
    @memcpy(name_buf[0..name.len], name);
    name_buf[name.len] = 0;
    // A name with a zero byte is no name
    if (std.mem.indexOfScalar(u8, name, 0) != null) return null;

    const answer = gpa.alloc(u8, 4096) catch return null;
    defer gpa.free(answer);
    const n = sys.dns.resQuery(&name_buf, CLASS_IN, rtype, answer);
    if (n < 0) return null;
    return gpa.dupe(u8, answer[0..@intCast(n)]) catch null;
}

/// The resolver of the system.
pub const system: Dns = .{ .query_fn = systemQuery };

// ---------------------------------------------------------------------------------------------------------------
// Messages

/// A resource record of the answer section: the offset of the data in the message and its length.
const Record = struct { rdata: usize, rdlen: usize };

/// The longest name: 255 bytes (RFC 1035).
const MAX_NAME = 255;

/// Expands a (possibly compressed) domain name that starts at `pos` and appends it, with dots, to `out`. Returns the
/// position after the name in the message (a compression pointer ends it), or null if the name is invalid.
fn expandName(msg: []const u8, start: usize, out: ?*std.ArrayList(u8)) Error!?usize {
    var pos = start;
    var end: ?usize = null;
    var jumps: usize = 0;
    var first = true;
    while (true) {
        if (pos >= msg.len) return null;
        const len: usize = msg[pos];
        if (len == 0) {
            pos += 1;
            break;
        }
        switch (len & 0xc0) {
            0x00 => {
                if (pos + 1 + len > msg.len) return null;
                if (out) |o| {
                    if (o.items.len + len + 1 > MAX_NAME) return null;
                    if (!first) try o.append(gpa, '.');
                    try o.appendSlice(gpa, msg[pos + 1 ..][0..len]);
                }
                first = false;
                pos += 1 + len;
            },
            0xc0 => {
                if (pos + 1 >= msg.len) return null;
                const ptr = ((len & 0x3f) << 8) | @as(usize, msg[pos + 1]);
                if (end == null) end = pos + 2;
                jumps += 1;
                if (jumps > 64) return null;
                pos = ptr;
            },
            else => return null,
        }
    }
    return end orelse pos;
}

fn be16(b: []const u8) u16 {
    return std.mem.readInt(u16, b[0..2], .big);
}

/// The records of the given type in the answer section of a response; null if the message is not a DNS message.
fn answers(msg: []const u8, rtype: u16, list: *std.ArrayList(Record)) Error!bool {
    if (msg.len < 12) return false;
    const qdcount = be16(msg[4..]);
    const ancount = be16(msg[6..]);
    var pos: usize = 12;
    for (0..qdcount) |_| {
        pos = ((try expandName(msg, pos, null)) orelse return false) + 4;
    }
    for (0..ancount) |_| {
        const after = (try expandName(msg, pos, null)) orelse break;
        if (after + 10 > msg.len) break;
        const hdr = msg[after..][0..10];
        const t = be16(hdr[0..]);
        const rdlen: usize = be16(hdr[8..]);
        const rdata = after + 10;
        if (rdata + rdlen > msg.len) break;
        if (t == rtype) try list.append(gpa, .{ .rdata = rdata, .rdlen = rdlen });
        pos = rdata + rdlen;
    }
    return true;
}

pub const Srv = struct {
    priority: u16,
    weight: u16,
    port: u16,
    /// Allocated with `sys.allocator`.
    target: []u8,
};

pub const NaptrFlag = enum { none, a, s };

pub const Naptr = struct {
    order: u16,
    preference: u16,
    flag: NaptrFlag,
    /// Allocated with `sys.allocator`.
    target: []u8,
};

pub fn freeSrv(records: []Srv) void {
    for (records) |r| gpa.free(r.target);
    gpa.free(records);
}

pub fn freeNaptr(records: []Naptr) void {
    for (records) |r| gpa.free(r.target);
    gpa.free(records);
}

pub fn freeNames(names: [][]u8) void {
    for (names) |n| gpa.free(n);
    gpa.free(names);
}

/// The answer records of the type, empty if the query fails. The message is freed with `gpa`.
fn queryRecords(dns: Dns, name: []const u8, rtype: u16, msg_out: *?[]u8, records: *std.ArrayList(Record)) Error!void {
    const msg = dns.query(name, rtype) orelse return;
    msg_out.* = msg;
    if (!try answers(msg, rtype, records)) records.clearRetainingCapacity();
}

/// The IPv4 addresses of a name; empty if there are none or the query fails.
pub fn queryA(dns: Dns, name: []const u8) Error![][4]u8 {
    var msg: ?[]u8 = null;
    defer if (msg) |m| gpa.free(m);
    var records: std.ArrayList(Record) = .empty;
    defer records.deinit(gpa);
    try queryRecords(dns, name, TYPE_A, &msg, &records);

    var result: std.ArrayList([4]u8) = .empty;
    errdefer result.deinit(gpa);
    for (records.items) |r| {
        if (r.rdlen != 4) continue;
        try result.append(gpa, msg.?[r.rdata..][0..4].*);
    }
    return result.toOwnedSlice(gpa);
}

/// The IPv6 addresses of a name; empty if there are none or the query fails.
pub fn queryAaaa(dns: Dns, name: []const u8) Error![][16]u8 {
    var msg: ?[]u8 = null;
    defer if (msg) |m| gpa.free(m);
    var records: std.ArrayList(Record) = .empty;
    defer records.deinit(gpa);
    try queryRecords(dns, name, TYPE_AAAA, &msg, &records);

    var result: std.ArrayList([16]u8) = .empty;
    errdefer result.deinit(gpa);
    for (records.items) |r| {
        if (r.rdlen != 16) continue;
        try result.append(gpa, msg.?[r.rdata..][0..16].*);
    }
    return result.toOwnedSlice(gpa);
}

fn nameAt(msg: []const u8, pos: usize) Error!?[]u8 {
    var name: std.ArrayList(u8) = .empty;
    errdefer name.deinit(gpa);
    _ = (try expandName(msg, pos, &name)) orelse {
        name.deinit(gpa);
        return null;
    };
    return try name.toOwnedSlice(gpa);
}

/// The targets of the pointer records of a name; free them with `freeNames`.
pub fn queryPtr(dns: Dns, name: []const u8) Error![][]u8 {
    var msg: ?[]u8 = null;
    defer if (msg) |m| gpa.free(m);
    var records: std.ArrayList(Record) = .empty;
    defer records.deinit(gpa);
    try queryRecords(dns, name, TYPE_PTR, &msg, &records);

    var result: std.ArrayList([]u8) = .empty;
    errdefer {
        for (result.items) |n| gpa.free(n);
        result.deinit(gpa);
    }
    for (records.items) |r| {
        if (try nameAt(msg.?, r.rdata)) |n| {
            errdefer gpa.free(n);
            try result.append(gpa, n);
        }
    }
    return result.toOwnedSlice(gpa);
}

/// The service records of a name; free them with `freeSrv`.
pub fn querySrv(dns: Dns, name: []const u8) Error![]Srv {
    var msg: ?[]u8 = null;
    defer if (msg) |m| gpa.free(m);
    var records: std.ArrayList(Record) = .empty;
    defer records.deinit(gpa);
    try queryRecords(dns, name, TYPE_SRV, &msg, &records);

    var result: std.ArrayList(Srv) = .empty;
    errdefer {
        for (result.items) |r| gpa.free(r.target);
        result.deinit(gpa);
    }
    for (records.items) |r| {
        if (r.rdlen < 7) continue;
        const m = msg.?;
        const d = m[r.rdata..];
        const target = (try nameAt(m, r.rdata + 6)) orelse continue;
        errdefer gpa.free(target);
        try result.append(gpa, .{ .priority = be16(d[0..]), .weight = be16(d[2..]), .port = be16(d[4..]), .target = target });
    }
    return result.toOwnedSlice(gpa);
}

const SERVICE_NAME = "x-sciondiscovery:tcp";

/// The NAPTR records of a name for the SCION discovery service (the others are ignored); free them with `freeNaptr`.
pub fn queryNaptr(dns: Dns, name: []const u8) Error![]Naptr {
    var msg: ?[]u8 = null;
    defer if (msg) |m| gpa.free(m);
    var records: std.ArrayList(Record) = .empty;
    defer records.deinit(gpa);
    try queryRecords(dns, name, TYPE_NAPTR, &msg, &records);

    var result: std.ArrayList(Naptr) = .empty;
    errdefer {
        for (result.items) |r| gpa.free(r.target);
        result.deinit(gpa);
    }
    for (records.items) |r| {
        if (r.rdlen < 5) continue;
        const m = msg.?;
        const d = m[r.rdata..][0..r.rdlen];
        const order = be16(d[0..]);
        const preference = be16(d[2..]);

        // Three character strings: the flags, the service and the regular expression
        var pos: usize = 4;
        var strings: [3][]const u8 = undefined;
        var ok = true;
        for (&strings) |*s| {
            if (pos >= d.len or pos + 1 + d[pos] > d.len) {
                ok = false;
                break;
            }
            s.* = d[pos + 1 ..][0..d[pos]];
            pos += 1 + d[pos];
        }
        if (!ok) continue;
        // Ignore flags other than 'A', 'S' or empty
        const flag: NaptrFlag = if (strings[0].len == 0)
            .none
        else if (std.mem.eql(u8, strings[0], "A"))
            .a
        else if (std.mem.eql(u8, strings[0], "S"))
            .s
        else
            continue;
        // Ignore services other than scion discovery
        if (!std.mem.eql(u8, strings[1], SERVICE_NAME)) continue;
        // The regular expression is empty
        if (strings[2].len != 0) continue;
        const target = (try nameAt(m, r.rdata + pos)) orelse continue;
        errdefer gpa.free(target);
        try result.append(gpa, .{ .order = order, .preference = preference, .flag = flag, .target = target });
    }
    return result.toOwnedSlice(gpa);
}

// ---------------------------------------------------------------------------------------------------------------
// Tests, with the message builder that other tests use as well

const testing = std.testing;

pub const testing_support = struct {
    pub fn nameBytes(out: *std.ArrayList(u8), name: []const u8) !void {
        var it = std.mem.tokenizeScalar(u8, name, '.');
        while (it.next()) |label| {
            try out.append(gpa, @intCast(label.len));
            try out.appendSlice(gpa, label);
        }
        try out.append(gpa, 0);
    }

    /// A response with the question `qname` and the answers (type, rdata). The names in the answers refer to the question
    /// name with a compression pointer.
    pub fn response(qname: []const u8, qtype: u16, answers_list: []const struct { u16, []const u8 }) ![]u8 {
        var msg: std.ArrayList(u8) = .empty;
        errdefer msg.deinit(gpa);
        try msg.appendSlice(gpa, &.{ 0x12, 0x34, 0x81, 0x80, 0, 1 });
        var count: [2]u8 = undefined;
        std.mem.writeInt(u16, &count, @intCast(answers_list.len), .big);
        try msg.appendSlice(gpa, &count);
        try msg.appendSlice(gpa, &.{ 0, 0, 0, 0 });
        try nameBytes(&msg, qname);
        var w: [4]u8 = undefined;
        std.mem.writeInt(u16, w[0..2], qtype, .big);
        std.mem.writeInt(u16, w[2..4], CLASS_IN, .big);
        try msg.appendSlice(gpa, &w);
        for (answers_list) |a| {
            try msg.appendSlice(gpa, &.{ 0xc0, 12 });
            var rr: [10]u8 = undefined;
            std.mem.writeInt(u16, rr[0..2], a[0], .big);
            std.mem.writeInt(u16, rr[2..4], CLASS_IN, .big);
            std.mem.writeInt(u32, rr[4..8], 60, .big);
            std.mem.writeInt(u16, rr[8..10], @intCast(a[1].len), .big);
            try msg.appendSlice(gpa, &rr);
            try msg.appendSlice(gpa, a[1]);
        }
        return msg.toOwnedSlice(gpa);
    }

    pub fn srvRdata(out: *std.ArrayList(u8), priority: u16, weight: u16, port: u16, target: []const u8) !void {
        var b: [6]u8 = undefined;
        std.mem.writeInt(u16, b[0..2], priority, .big);
        std.mem.writeInt(u16, b[2..4], weight, .big);
        std.mem.writeInt(u16, b[4..6], port, .big);
        try out.appendSlice(gpa, &b);
        try nameBytes(out, target);
    }

    pub fn naptrRdata(out: *std.ArrayList(u8), order: u16, pref: u16, flags: []const u8, service: []const u8, regexp: []const u8, target: []const u8) !void {
        var b: [4]u8 = undefined;
        std.mem.writeInt(u16, b[0..2], order, .big);
        std.mem.writeInt(u16, b[2..4], pref, .big);
        try out.appendSlice(gpa, &b);
        for ([_][]const u8{ flags, service, regexp }) |s| {
            try out.append(gpa, @intCast(s.len));
            try out.appendSlice(gpa, s);
        }
        try nameBytes(out, target);
    }
};

/// A DNS that answers from a list of records.
pub const FakeDns = struct {
    const Entry = struct { name: []const u8, rtype: u16, rdata: []u8 };
    entries: std.ArrayList(Entry) = .empty,

    pub fn deinit(self: *FakeDns) void {
        for (self.entries.items) |e| gpa.free(e.rdata);
        self.entries.deinit(gpa);
    }

    pub fn add(self: *FakeDns, name: []const u8, rtype: u16, rdata: []const u8) !void {
        try self.entries.append(gpa, .{ .name = name, .rtype = rtype, .rdata = try gpa.dupe(u8, rdata) });
    }

    pub fn dns(self: *FakeDns) Dns {
        return .{ .ctx = self, .query_fn = query };
    }

    fn query(ctx: ?*anyopaque, name: []const u8, rtype: u16) ?[]u8 {
        const self: *FakeDns = @ptrCast(@alignCast(ctx.?));
        var list: std.ArrayList(struct { u16, []const u8 }) = .empty;
        defer list.deinit(gpa);
        for (self.entries.items) |e| {
            if (e.rtype == rtype and std.mem.eql(u8, e.name, name)) list.append(gpa, .{ rtype, e.rdata }) catch return null;
        }
        if (list.items.len == 0) return null;
        return testing_support.response(name, rtype, list.items) catch null;
    }
};

test "dns: names follow compression pointers" {
    var msg: std.ArrayList(u8) = .empty;
    defer msg.deinit(gpa);
    try msg.appendNTimes(gpa, 0, 12);
    try testing_support.nameBytes(&msg, "example.com");
    const ptr_pos = msg.items.len;
    try msg.appendSlice(gpa, &.{ 3, 'w', 'w', 'w', 0xc0, 12 });

    var name: std.ArrayList(u8) = .empty;
    defer name.deinit(gpa);
    try testing.expectEqual(@as(?usize, ptr_pos), try expandName(msg.items, 12, &name));
    try testing.expectEqualStrings("example.com", name.items);
    name.clearRetainingCapacity();
    try testing.expectEqual(@as(?usize, msg.items.len), try expandName(msg.items, ptr_pos, &name));
    try testing.expectEqualStrings("www.example.com", name.items);

    // A pointer loop, a name that ends too early and a label of an unknown type are rejected
    try testing.expectEqual(@as(?usize, null), try expandName(&.{ 0xc0, 0 }, 0, null));
    try testing.expectEqual(@as(?usize, null), try expandName(&.{ 3, 'a', 'b' }, 0, null));
    try testing.expectEqual(@as(?usize, null), try expandName(&.{ 0x40, 0 }, 0, null));
    try testing.expectEqual(@as(?usize, null), try expandName(&.{0xc0}, 0, null));
}

test "dns: addresses" {
    var fake: FakeDns = .{};
    defer fake.deinit();
    try fake.add("a.example.com", TYPE_A, &.{ 10, 0, 0, 1 });
    try fake.add("a.example.com", TYPE_A, &.{ 10, 0, 0, 2 });
    // a record with the wrong length is skipped
    try fake.add("a.example.com", TYPE_A, &.{ 10, 0, 0 });
    var ip6: [16]u8 = @splat(0);
    ip6[15] = 1;
    try fake.add("a.example.com", TYPE_AAAA, &ip6);

    const a = try queryA(fake.dns(), "a.example.com");
    defer gpa.free(a);
    try testing.expectEqual(@as(usize, 2), a.len);
    try testing.expectEqual([4]u8{ 10, 0, 0, 2 }, a[1]);
    const aaaa = try queryAaaa(fake.dns(), "a.example.com");
    defer gpa.free(aaaa);
    try testing.expectEqual(@as(usize, 1), aaaa.len);
    try testing.expectEqual(ip6, aaaa[0]);
    // unknown names have no addresses
    const none = try queryA(fake.dns(), "unknown.example.com");
    try testing.expectEqual(@as(usize, 0), none.len);
}

test "dns: pointer and service records" {
    var fake: FakeDns = .{};
    defer fake.deinit();
    var rdata: std.ArrayList(u8) = .empty;
    defer rdata.deinit(gpa);
    try testing_support.nameBytes(&rdata, "instance.example.com");
    try fake.add("d", TYPE_PTR, rdata.items);
    rdata.clearRetainingCapacity();
    try testing_support.srvRdata(&rdata, 1, 2, 3, "ds.example.com");
    try fake.add("d", TYPE_SRV, rdata.items);
    // too short for an SRV record
    try fake.add("d", TYPE_SRV, &.{ 0, 0, 0, 0, 0, 0 });

    const ptr = try queryPtr(fake.dns(), "d");
    defer freeNames(ptr);
    try testing.expectEqual(@as(usize, 1), ptr.len);
    try testing.expectEqualStrings("instance.example.com", ptr[0]);
    const srv = try querySrv(fake.dns(), "d");
    defer freeSrv(srv);
    try testing.expectEqual(@as(usize, 1), srv.len);
    try testing.expectEqual(@as(u16, 1), srv[0].priority);
    try testing.expectEqual(@as(u16, 2), srv[0].weight);
    try testing.expectEqual(@as(u16, 3), srv[0].port);
    try testing.expectEqualStrings("ds.example.com", srv[0].target);
}

test "naptr_records_are_parsed_and_filtered" {
    var fake: FakeDns = .{};
    defer fake.deinit();
    var rdata: std.ArrayList(u8) = .empty;
    defer rdata.deinit(gpa);
    try testing_support.naptrRdata(&rdata, 5, 7, "A", "x-sciondiscovery:tcp", "", "a.example.com");
    try fake.add("d", TYPE_NAPTR, rdata.items);
    rdata.clearRetainingCapacity();
    try testing_support.naptrRdata(&rdata, 1, 1, "A", "x-other:tcp", "", "b.example.com");
    try fake.add("d", TYPE_NAPTR, rdata.items);
    rdata.clearRetainingCapacity();
    try testing_support.naptrRdata(&rdata, 1, 2, "A", "x-sciondiscovery:tcp", "!a!b!", "c.example.com");
    try fake.add("d", TYPE_NAPTR, rdata.items);
    rdata.clearRetainingCapacity();
    try testing_support.naptrRdata(&rdata, 1, 3, "U", "x-sciondiscovery:tcp", "", "d.example.com");
    try fake.add("d", TYPE_NAPTR, rdata.items);
    rdata.clearRetainingCapacity();
    try testing_support.naptrRdata(&rdata, 9, 9, "", "x-sciondiscovery:tcp", "", "e.example.com");
    try fake.add("d", TYPE_NAPTR, rdata.items);
    rdata.clearRetainingCapacity();
    try testing_support.naptrRdata(&rdata, 8, 8, "S", "x-sciondiscovery:tcp", "", "f.example.com");
    try fake.add("d", TYPE_NAPTR, rdata.items);
    // truncated: the strings do not fit
    try fake.add("d", TYPE_NAPTR, &.{ 0, 1, 0, 1, 5, 'A' });

    const records = try queryNaptr(fake.dns(), "d");
    defer freeNaptr(records);
    try testing.expectEqual(@as(usize, 3), records.len);
    try testing.expectEqual(@as(u16, 5), records[0].order);
    try testing.expectEqual(@as(u16, 7), records[0].preference);
    try testing.expectEqual(NaptrFlag.a, records[0].flag);
    try testing.expectEqualStrings("a.example.com", records[0].target);
    try testing.expectEqual(NaptrFlag.none, records[1].flag);
    try testing.expectEqual(NaptrFlag.s, records[2].flag);
}

test "dns: messages that are not DNS messages" {
    const Garbage = struct {
        fn query(_: ?*anyopaque, _: []const u8, _: u16) ?[]u8 {
            return gpa.dupe(u8, "short") catch null;
        }
    };
    const dns: Dns = .{ .query_fn = Garbage.query };
    const a = try queryA(dns, "x");
    try testing.expectEqual(@as(usize, 0), a.len);

    // an answer count that is larger than the message: the answers that exist are used
    var msg: std.ArrayList(u8) = .empty;
    defer msg.deinit(gpa);
    try msg.appendSlice(gpa, &.{ 0, 0, 0x81, 0x80, 0, 0, 0, 9, 0, 0, 0, 0 });
    var list: std.ArrayList(Record) = .empty;
    defer list.deinit(gpa);
    try testing.expect(try answers(msg.items, TYPE_A, &list));
    try testing.expectEqual(@as(usize, 0), list.items.len);
}

test "dns: the system resolver" {
    // Names that cannot be queried are no error, but no answer
    try testing.expectEqual(@as(?[]u8, null), system.query("a\x00b", TYPE_A));
    var long: [300]u8 = undefined;
    @memset(&long, 'x');
    try testing.expectEqual(@as(?[]u8, null), system.query(&long, TYPE_A));
}
