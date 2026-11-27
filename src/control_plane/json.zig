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

//! A small strict JSON parser (RFC 8259) for the topology file: it builds a tree of nodes that refer into one copy of
//! the text (`std.json` is too large for a microcontroller). Strings are unescaped in place, numbers are not
//! converted (the topology has none that it uses).

const std = @import("std");
const sys = @import("../sys.zig");

const gpa = sys.allocator;

pub const ParseError = error{ JsonInvalid, OutOfMemory };

pub const Tag = enum { object, array, string, number, true_value, false_value, null_value };

/// A node. The children of an array are its values. The children of an object are its keys (strings) and values in the
/// order of the text: key, value, key, value, ...
pub const Node = struct {
    tag: Tag,
    /// The text of a string (unescaped) or of a number, in the copy of the document.
    start: u32 = 0,
    len: u32 = 0,
    /// The index of the first child and of the next sibling; 0 for none (the root is the node 0, so no one points to it).
    first_child: u32 = 0,
    next: u32 = 0,
};

/// How deep the values may be nested (the C library of csnet limits the number of tokens instead).
const MAX_DEPTH = 64;

pub const Document = struct {
    /// The copy of the text with the unescaped strings.
    buf: []u8,
    nodes: std.ArrayList(Node),

    pub fn deinit(self: *Document) void {
        gpa.free(self.buf);
        self.nodes.deinit(gpa);
        self.* = undefined;
    }

    pub const root: u32 = 0;

    pub fn tag(self: *const Document, node: u32) Tag {
        return self.nodes.items[node].tag;
    }

    /// The text of a string or number node.
    pub fn text(self: *const Document, node: u32) []const u8 {
        const n = self.nodes.items[node];
        return self.buf[n.start..][0..n.len];
    }

    /// The text of the node if it is a string.
    pub fn string(self: *const Document, node: ?u32) ?[]const u8 {
        const i = node orelse return null;
        return if (self.tag(i) == .string) self.text(i) else null;
    }

    pub fn firstChild(self: *const Document, node: u32) ?u32 {
        const c = self.nodes.items[node].first_child;
        return if (c == 0) null else c;
    }

    pub fn nextSibling(self: *const Document, node: u32) ?u32 {
        const n = self.nodes.items[node].next;
        return if (n == 0) null else n;
    }

    /// The value of the member `key` of an object node, null if there is none or if the node is not an object. Like
    /// serde_json, the last member wins if a key is repeated.
    pub fn get(self: *const Document, object: ?u32, key: []const u8) ?u32 {
        const o = object orelse return null;
        if (self.tag(o) != .object) return null;
        var result: ?u32 = null;
        var it = self.members(o);
        while (it.next()) |m| {
            if (std.mem.eql(u8, self.text(m.key), key)) result = m.value;
        }
        return result;
    }

    pub const Member = struct { key: u32, value: u32 };

    pub const Members = struct {
        doc: *const Document,
        cur: ?u32,

        pub fn next(self: *Members) ?Member {
            const key = self.cur orelse return null;
            const value = self.doc.nextSibling(key).?;
            self.cur = self.doc.nextSibling(value);
            return .{ .key = key, .value = value };
        }
    };

    /// The members of an object node in the order of the text.
    pub fn members(self: *const Document, object: u32) Members {
        return .{ .doc = self, .cur = self.firstChild(object) };
    }

    pub fn parse(src: []const u8) ParseError!Document {
        if (src.len >= std.math.maxInt(u32)) return error.JsonInvalid;
        const buf = try gpa.dupe(u8, src);
        errdefer gpa.free(buf);
        var p: Parser = .{ .buf = buf, .nodes = .empty };
        errdefer p.nodes.deinit(gpa);
        p.skipWhitespace();
        _ = try p.value(0);
        p.skipWhitespace();
        if (p.pos != buf.len) return error.JsonInvalid;
        return .{ .buf = buf, .nodes = p.nodes };
    }
};

const Parser = struct {
    buf: []u8,
    pos: usize = 0,
    nodes: std.ArrayList(Node),

    fn skipWhitespace(self: *Parser) void {
        while (self.pos < self.buf.len) : (self.pos += 1) {
            switch (self.buf[self.pos]) {
                ' ', '\t', '\n', '\r' => {},
                else => return,
            }
        }
    }

    fn peek(self: *const Parser) ?u8 {
        return if (self.pos < self.buf.len) self.buf[self.pos] else null;
    }

    fn add(self: *Parser, node: Node) ParseError!u32 {
        try self.nodes.append(gpa, node);
        return @intCast(self.nodes.items.len - 1);
    }

    fn literal(self: *Parser, word: []const u8, tag: Tag) ParseError!u32 {
        if (!std.mem.startsWith(u8, self.buf[self.pos..], word)) return error.JsonInvalid;
        self.pos += word.len;
        return self.add(.{ .tag = tag });
    }

    fn value(self: *Parser, depth: usize) ParseError!u32 {
        if (depth > MAX_DEPTH) return error.JsonInvalid;
        const c = self.peek() orelse return error.JsonInvalid;
        switch (c) {
            '{' => return self.object(depth),
            '[' => return self.array(depth),
            '"' => return self.string(),
            't' => return self.literal("true", .true_value),
            'f' => return self.literal("false", .false_value),
            'n' => return self.literal("null", .null_value),
            '-', '0'...'9' => return self.number(),
            else => return error.JsonInvalid,
        }
    }

    fn object(self: *Parser, depth: usize) ParseError!u32 {
        const index = try self.add(.{ .tag = .object });
        self.pos += 1; // {
        self.skipWhitespace();
        if (self.peek() == '}') {
            self.pos += 1;
            return index;
        }
        var last: u32 = 0;
        while (true) {
            self.skipWhitespace();
            if (self.peek() != '"') return error.JsonInvalid;
            const key = try self.string();
            self.skipWhitespace();
            if (self.peek() != ':') return error.JsonInvalid;
            self.pos += 1;
            self.skipWhitespace();
            const val = try self.value(depth + 1);
            self.nodes.items[key].next = val;
            if (last == 0) self.nodes.items[index].first_child = key else self.nodes.items[last].next = key;
            last = val;
            self.skipWhitespace();
            switch (self.peek() orelse return error.JsonInvalid) {
                ',' => self.pos += 1,
                '}' => {
                    self.pos += 1;
                    return index;
                },
                else => return error.JsonInvalid,
            }
        }
    }

    fn array(self: *Parser, depth: usize) ParseError!u32 {
        const index = try self.add(.{ .tag = .array });
        self.pos += 1; // [
        self.skipWhitespace();
        if (self.peek() == ']') {
            self.pos += 1;
            return index;
        }
        var last: u32 = 0;
        while (true) {
            self.skipWhitespace();
            const val = try self.value(depth + 1);
            if (last == 0) self.nodes.items[index].first_child = val else self.nodes.items[last].next = val;
            last = val;
            self.skipWhitespace();
            switch (self.peek() orelse return error.JsonInvalid) {
                ',' => self.pos += 1,
                ']' => {
                    self.pos += 1;
                    return index;
                },
                else => return error.JsonInvalid,
            }
        }
    }

    fn hex4(self: *Parser) ParseError!u21 {
        if (self.buf.len - self.pos < 4) return error.JsonInvalid;
        var v: u21 = 0;
        for (self.buf[self.pos..][0..4]) |c| {
            const d = std.fmt.charToDigit(c, 16) catch return error.JsonInvalid;
            v = v * 16 + d;
        }
        self.pos += 4;
        return v;
    }

    /// Parses a string and unescapes it in place: the unescaped text is never longer than the escaped one.
    fn string(self: *Parser) ParseError!u32 {
        self.pos += 1; // "
        const start = self.pos;
        var w = start;
        while (true) {
            if (self.pos >= self.buf.len) return error.JsonInvalid;
            const c = self.buf[self.pos];
            self.pos += 1;
            switch (c) {
                '"' => break,
                0...0x1f => return error.JsonInvalid,
                '\\' => {
                    if (self.pos >= self.buf.len) return error.JsonInvalid;
                    const e = self.buf[self.pos];
                    self.pos += 1;
                    switch (e) {
                        '"', '\\', '/' => {
                            self.buf[w] = e;
                            w += 1;
                        },
                        'b' => {
                            self.buf[w] = 0x08;
                            w += 1;
                        },
                        'f' => {
                            self.buf[w] = 0x0c;
                            w += 1;
                        },
                        'n' => {
                            self.buf[w] = '\n';
                            w += 1;
                        },
                        'r' => {
                            self.buf[w] = '\r';
                            w += 1;
                        },
                        't' => {
                            self.buf[w] = '\t';
                            w += 1;
                        },
                        'u' => {
                            var cp = try self.hex4();
                            if (cp >= 0xd800 and cp < 0xdc00) {
                                // A high surrogate needs a low one
                                if (self.buf.len - self.pos < 2 or self.buf[self.pos] != '\\' or self.buf[self.pos + 1] != 'u') return error.JsonInvalid;
                                self.pos += 2;
                                const low = try self.hex4();
                                if (low < 0xdc00 or low >= 0xe000) return error.JsonInvalid;
                                cp = 0x10000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
                            } else if (cp >= 0xdc00 and cp < 0xe000) {
                                return error.JsonInvalid;
                            }
                            w += std.unicode.utf8Encode(cp, self.buf[w..]) catch return error.JsonInvalid;
                        },
                        else => return error.JsonInvalid,
                    }
                },
                else => {
                    self.buf[w] = c;
                    w += 1;
                },
            }
        }
        if (!std.unicode.utf8ValidateSlice(self.buf[start..w])) return error.JsonInvalid;
        return self.add(.{ .tag = .string, .start = @intCast(start), .len = @intCast(w - start) });
    }

    fn digits(self: *Parser) bool {
        const begin = self.pos;
        while (self.pos < self.buf.len and std.ascii.isDigit(self.buf[self.pos])) self.pos += 1;
        return self.pos > begin;
    }

    fn number(self: *Parser) ParseError!u32 {
        const start = self.pos;
        if (self.peek() == '-') self.pos += 1;
        // An integer part without leading zeros
        if (self.peek() == '0') {
            self.pos += 1;
        } else if (!self.digits()) return error.JsonInvalid;
        if (self.peek() == '.') {
            self.pos += 1;
            if (!self.digits()) return error.JsonInvalid;
        }
        if (self.peek() == 'e' or self.peek() == 'E') {
            self.pos += 1;
            if (self.peek() == '+' or self.peek() == '-') self.pos += 1;
            if (!self.digits()) return error.JsonInvalid;
        }
        return self.add(.{ .tag = .number, .start = @intCast(start), .len = @intCast(self.pos - start) });
    }
};

const testing = std.testing;

fn expectInvalid(src: []const u8) !void {
    try testing.expectError(error.JsonInvalid, Document.parse(src));
}

test "json: values" {
    var d = try Document.parse(
        \\ {"a": [1, -2.5e3, true, false, null, "x"], "b": {"c": "d"}, "e": [], "f": {}}
    );
    defer d.deinit();
    try testing.expectEqual(Tag.object, d.tag(Document.root));
    const a = d.get(Document.root, "a").?;
    try testing.expectEqual(Tag.array, d.tag(a));
    var it = d.firstChild(a);
    const expected = [_]Tag{ .number, .number, .true_value, .false_value, .null_value, .string };
    for (expected) |tag| {
        try testing.expectEqual(tag, d.tag(it.?));
        it = d.nextSibling(it.?);
    }
    try testing.expectEqual(@as(?u32, null), it);
    try testing.expectEqualStrings("-2.5e3", d.text(d.nextSibling(d.firstChild(a).?).?));
    try testing.expectEqualStrings("d", d.string(d.get(d.get(Document.root, "b"), "c")).?);
    try testing.expectEqual(@as(?u32, null), d.firstChild(d.get(Document.root, "e").?));
    try testing.expectEqual(@as(?u32, null), d.get(Document.root, "missing"));
    // a non-object has no members, and a non-string is no string
    try testing.expectEqual(@as(?u32, null), d.get(a, "x"));
    try testing.expectEqual(@as(?[]const u8, null), d.string(a));
    try testing.expectEqual(@as(?[]const u8, null), d.string(null));
}

test "json: members keep the order of the text, the last of a repeated key wins" {
    var d = try Document.parse(
        \\{"z": 1, "a": 2, "z": 3}
    );
    defer d.deinit();
    var it = d.members(Document.root);
    try testing.expectEqualStrings("z", d.text(it.next().?.key));
    try testing.expectEqualStrings("a", d.text(it.next().?.key));
    const last = it.next().?;
    try testing.expectEqualStrings("z", d.text(last.key));
    try testing.expectEqual(@as(?Document.Member, null), it.next());
    try testing.expectEqualStrings("3", d.text(d.get(Document.root, "z").?));
}

test "json: strings are unescaped" {
    var d = try Document.parse(
        \\["a\"b\\c\/d\n\t\r\b\f", "\u00e9\u20ac\ud83d\ude00", "plain \u0041", "ünï"]
    );
    defer d.deinit();
    var it = d.firstChild(Document.root).?;
    try testing.expectEqualStrings("a\"b\\c/d\n\t\r\x08\x0c", d.text(it));
    it = d.nextSibling(it).?;
    try testing.expectEqualStrings("é€😀", d.text(it));
    it = d.nextSibling(it).?;
    try testing.expectEqualStrings("plain A", d.text(it));
    it = d.nextSibling(it).?;
    try testing.expectEqualStrings("ünï", d.text(it));
}

test "json: whitespace and top level values" {
    var d = try Document.parse(" \t\r\n42 \n");
    d.deinit();
    d = try Document.parse("\"x\"");
    d.deinit();
    d = try Document.parse("null");
    d.deinit();
}

test "json: invalid documents" {
    try expectInvalid("");
    try expectInvalid("   ");
    try expectInvalid("{");
    try expectInvalid("[1,]");
    try expectInvalid("{\"a\":1,}");
    try expectInvalid("{\"a\" 1}");
    try expectInvalid("{a: 1}");
    try expectInvalid("{\"a\":}");
    try expectInvalid("[1 2]");
    try expectInvalid("{} {}");
    try expectInvalid("{}x");
    try expectInvalid("tru");
    try expectInvalid("nul");
    try expectInvalid("01");
    try expectInvalid("-");
    try expectInvalid("1.");
    try expectInvalid(".5");
    try expectInvalid("1e");
    try expectInvalid("+1");
    try expectInvalid("'a'");
    try expectInvalid("\"unterminated");
    try expectInvalid("\"bad \\x escape\"");
    try expectInvalid("\"bad \\u12 escape\"");
    try expectInvalid("\"\\ud800\"");
    try expectInvalid("\"\\ud800\\u0041\"");
    try expectInvalid("\"\\udc00\"");
    try expectInvalid("\"control \x01 character\"");
    try expectInvalid("\"newline \n in string\"");
    try expectInvalid("\"\xff\xfe invalid utf8\"");
}

test "json: nesting is limited" {
    var deep: std.ArrayList(u8) = .empty;
    defer deep.deinit(testing.allocator);
    for (0..MAX_DEPTH) |_| try deep.append(testing.allocator, '[');
    for (0..MAX_DEPTH) |_| try deep.append(testing.allocator, ']');
    var d = try Document.parse(deep.items);
    d.deinit();
    deep.clearRetainingCapacity();
    for (0..MAX_DEPTH + 10) |_| try deep.append(testing.allocator, '[');
    for (0..MAX_DEPTH + 10) |_| try deep.append(testing.allocator, ']');
    try expectInvalid(deep.items);
}
