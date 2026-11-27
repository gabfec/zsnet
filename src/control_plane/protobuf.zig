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

//! The protobuf wire format (reading and the little writing the requests need). Internal to NET.

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;

const gpa = sys.allocator;

pub const WireType = enum(u3) {
    varint = 0,
    fixed64 = 1,
    length_delimited = 2,
    start_group = 3,
    end_group = 4,
    fixed32 = 5,
    _,
};

/// A field of a message. Malformed messages are `error.ControlServiceResponseInvalid`: the protobuf messages of the
/// library only come from the control service.
pub const Field = struct {
    number: u32,
    wire: WireType,
    /// The value of a varint field, of a fixed32 field (zero extended) or of a fixed64 field.
    value: u64 = 0,
    /// The bytes of a length delimited field (a string, bytes or a submessage), in the buffer of the reader.
    bytes: []const u8 = &.{},

    /// The value as an int32 (the value of a negative number takes ten bytes: only the lower 32 bits count).
    pub fn int32(self: Field) i32 {
        return @bitCast(@as(u32, @truncate(self.value)));
    }
};

pub const Reader = struct {
    buf: []const u8,
    pos: usize = 0,

    pub fn init(buf: []const u8) Reader {
        return .{ .buf = buf };
    }

    fn varint(self: *Reader) Error!u64 {
        var result: u64 = 0;
        var shift: u7 = 0;
        while (true) {
            if (self.pos >= self.buf.len) return error.ControlServiceResponseInvalid;
            const b = self.buf[self.pos];
            self.pos += 1;
            if (shift == 63 and b > 1) return error.ControlServiceResponseInvalid;
            result |= @as(u64, b & 0x7f) << @intCast(shift);
            if (b & 0x80 == 0) return result;
            shift += 7;
            if (shift > 63) return error.ControlServiceResponseInvalid;
        }
    }

    /// Reads the next field, null at the end of the message. Groups (a deprecated wire format) are not supported.
    pub fn next(self: *Reader) Error!?Field {
        if (self.pos >= self.buf.len) return null;
        const tag = try self.varint();
        const number = tag >> 3;
        if (number == 0 or number > 0x1fff_ffff) return error.ControlServiceResponseInvalid;
        const wire: WireType = @enumFromInt(@as(u3, @truncate(tag)));
        switch (wire) {
            .varint => return .{ .number = @intCast(number), .wire = wire, .value = try self.varint() },
            .fixed64 => {
                if (self.buf.len - self.pos < 8) return error.ControlServiceResponseInvalid;
                const v = std.mem.readInt(u64, self.buf[self.pos..][0..8], .little);
                self.pos += 8;
                return .{ .number = @intCast(number), .wire = wire, .value = v };
            },
            .fixed32 => {
                if (self.buf.len - self.pos < 4) return error.ControlServiceResponseInvalid;
                const v = std.mem.readInt(u32, self.buf[self.pos..][0..4], .little);
                self.pos += 4;
                return .{ .number = @intCast(number), .wire = wire, .value = v };
            },
            .length_delimited => {
                const len = try self.varint();
                if (len > self.buf.len - self.pos) return error.ControlServiceResponseInvalid;
                const bytes = self.buf[self.pos..][0..@intCast(len)];
                self.pos += @intCast(len);
                return .{ .number = @intCast(number), .wire = wire, .bytes = bytes };
            },
            else => return error.ControlServiceResponseInvalid,
        }
    }

    /// The bytes of a length delimited field, `error.ControlServiceResponseInvalid` for another wire type.
    pub fn expectBytes(field: Field) Error![]const u8 {
        if (field.wire != .length_delimited) return error.ControlServiceResponseInvalid;
        return field.bytes;
    }

    /// The value of a varint field, `error.ControlServiceResponseInvalid` for another wire type.
    pub fn expectVarint(field: Field) Error!u64 {
        if (field.wire != .varint) return error.ControlServiceResponseInvalid;
        return field.value;
    }

    /// The value of a float field (fixed32), `error.ControlServiceResponseInvalid` for another wire type.
    pub fn expectFloat(field: Field) Error!f32 {
        if (field.wire != .fixed32) return error.ControlServiceResponseInvalid;
        return @bitCast(@as(u32, @intCast(field.value)));
    }
};

// ---------------------------------------------------------------------------------------------------------------
// Writing: what the requests need, and the tests that build messages

pub fn putVarint(out: *std.ArrayList(u8), value: u64) Error!void {
    var v = value;
    while (v >= 0x80) {
        try out.append(gpa, @as(u8, @intCast(v & 0x7f)) | 0x80);
        v >>= 7;
    }
    try out.append(gpa, @intCast(v));
}

fn putTag(out: *std.ArrayList(u8), number: u32, wire: WireType) Error!void {
    try putVarint(out, (@as(u64, number) << 3) | @intFromEnum(wire));
}

/// Writes a varint field; like in proto3, the value 0 is not written.
pub fn putVarintField(out: *std.ArrayList(u8), number: u32, value: u64) Error!void {
    if (value == 0) return;
    try putTag(out, number, .varint);
    try putVarint(out, value);
}

/// Writes a bytes, string or message field (also when it is empty).
pub fn putBytesField(out: *std.ArrayList(u8), number: u32, bytes: []const u8) Error!void {
    try putTag(out, number, .length_delimited);
    try putVarint(out, bytes.len);
    try out.appendSlice(gpa, bytes);
}

/// Writes a float field.
pub fn putFloatField(out: *std.ArrayList(u8), number: u32, value: f32) Error!void {
    try putTag(out, number, .fixed32);
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, @bitCast(value), .little);
    try out.appendSlice(gpa, &b);
}

const testing = std.testing;

fn collect(buf: []const u8, out: *std.ArrayList(Field)) Error!void {
    var r = Reader.init(buf);
    while (try r.next()) |f| try out.append(testing.allocator, f);
}

test "protobuf: varints" {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    // the examples of the protobuf documentation: 1 -> 01, 300 -> ac 02
    try putVarint(&out, 1);
    try putVarint(&out, 300);
    try putVarint(&out, std.math.maxInt(u64));
    try testing.expectEqualSlices(u8, &.{ 0x01, 0xac, 0x02, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01 }, out.items);

    var fields: std.ArrayList(Field) = .empty;
    defer fields.deinit(testing.allocator);
    // field 1: varint 150 (the example of the documentation: 08 96 01)
    try collect(&.{ 0x08, 0x96, 0x01 }, &fields);
    try testing.expectEqual(@as(usize, 1), fields.items.len);
    try testing.expectEqual(@as(u32, 1), fields.items[0].number);
    try testing.expectEqual(@as(u64, 150), fields.items[0].value);
}

test "protobuf: all wire types" {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try putVarintField(&out, 1, 7);
    try putBytesField(&out, 2, "testing");
    try putFloatField(&out, 3, 47.5);
    // fixed64 field 4
    try out.appendSlice(gpa, &.{ 0x21, 1, 0, 0, 0, 0, 0, 0, 0x80 });
    // a negative int32 is ten bytes
    try out.appendSlice(gpa, &.{ 0x28, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01 });

    var r = Reader.init(out.items);
    var f = (try r.next()).?;
    try testing.expectEqual(@as(u64, 7), try Reader.expectVarint(f));
    f = (try r.next()).?;
    try testing.expectEqualStrings("testing", try Reader.expectBytes(f));
    f = (try r.next()).?;
    try testing.expectEqual(@as(f32, 47.5), try Reader.expectFloat(f));
    f = (try r.next()).?;
    try testing.expectEqual(WireType.fixed64, f.wire);
    try testing.expectEqual(@as(u64, 0x8000000000000001), f.value);
    f = (try r.next()).?;
    try testing.expectEqual(@as(i32, -1), f.int32());
    try testing.expectEqual(@as(?Field, null), try r.next());

    // the wrong wire type is rejected by the accessors
    try testing.expectError(error.ControlServiceResponseInvalid, Reader.expectBytes(.{ .number = 1, .wire = .varint }));
    try testing.expectError(error.ControlServiceResponseInvalid, Reader.expectVarint(.{ .number = 1, .wire = .fixed32 }));
    try testing.expectError(error.ControlServiceResponseInvalid, Reader.expectFloat(.{ .number = 1, .wire = .varint }));
}

test "protobuf: zero is not written" {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try putVarintField(&out, 1, 0);
    try testing.expectEqual(@as(usize, 0), out.items.len);
}

test "protobuf: malformed messages" {
    var fields: std.ArrayList(Field) = .empty;
    defer fields.deinit(testing.allocator);
    // a tag that does not end
    try testing.expectError(error.ControlServiceResponseInvalid, collect(&.{0xff}, &fields));
    // a varint that does not end
    try testing.expectError(error.ControlServiceResponseInvalid, collect(&.{ 0x08, 0x80 }, &fields));
    // a varint of eleven bytes
    try testing.expectError(error.ControlServiceResponseInvalid, collect(&.{ 0x08, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01 }, &fields));
    // the tenth byte may only be 0 or 1
    try testing.expectError(error.ControlServiceResponseInvalid, collect(&.{ 0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02 }, &fields));
    // a length that is longer than the message
    try testing.expectError(error.ControlServiceResponseInvalid, collect(&.{ 0x12, 0x05, 'a' }, &fields));
    // field number 0
    try testing.expectError(error.ControlServiceResponseInvalid, collect(&.{ 0x00, 0x01 }, &fields));
    // groups and the wire types 6 and 7
    try testing.expectError(error.ControlServiceResponseInvalid, collect(&.{0x0b}, &fields));
    try testing.expectError(error.ControlServiceResponseInvalid, collect(&.{0x0e}, &fields));
    // short fixed32 and fixed64
    try testing.expectError(error.ControlServiceResponseInvalid, collect(&.{ 0x0d, 1, 2, 3 }, &fields));
    try testing.expectError(error.ControlServiceResponseInvalid, collect(&.{ 0x09, 1, 2, 3, 4, 5, 6, 7 }, &fields));
    // 0xff 0xff 0xff is the invalid response of the tests of the segment lookup
    try testing.expectError(error.ControlServiceResponseInvalid, collect(&.{ 0xff, 0xff, 0xff }, &fields));
}
