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

//! A minimal HTTP/1.1 GET client for the bootstrapper (TCP through `sys`). Not built on the ESP32.

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const SocketAddr = @import("../addr.zig").SocketAddr;
const http2 = @import("http2.zig");

comptime {
    if (!sys.has_dns) @compileError("no bootstrapper on this platform");
}

const gpa = sys.allocator;

/// The largest response that is read.
const MAX_RESPONSE = 16 * 1024 * 1024;

/// Downloads `path` from the HTTP server at `addr` with a plain HTTP/1.1 request (`host` is the value of the Host
/// header; timeouts of 5 s for connecting and for the response); the body is allocated with `sys.allocator`. Only a
/// response with the status 200 counts. Every failure is `error.BootstrappingFail`.
pub fn get(addr: SocketAddr, host: []const u8, path: []const u8) Error![]u8 {
    var conn = http2.Connection.connect(addr, sys.monotonicMs() + http2.TIMEOUT_MS) catch return error.BootstrappingFail;
    defer conn.close();
    conn.deadline_ms = sys.monotonicMs() + http2.TIMEOUT_MS;

    var request: std.ArrayList(u8) = .empty;
    defer request.deinit(gpa);
    try request.appendSlice(gpa, "GET ");
    try request.appendSlice(gpa, path);
    try request.appendSlice(gpa, " HTTP/1.1\r\nHost: ");
    try request.appendSlice(gpa, host);
    try request.appendSlice(gpa, "\r\nAccept: */*\r\nConnection: close\r\n\r\n");
    conn.writeAll(request.items) catch return error.BootstrappingFail;

    var response: std.ArrayList(u8) = .empty;
    defer response.deinit(gpa);
    conn.readToEnd(&response, MAX_RESPONSE) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.BootstrappingFail,
    };
    return parseResponse(response.items);
}

/// Decodes a body with `Transfer-Encoding: chunked`.
fn decodeChunked(data_in: []const u8) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var data = data_in;
    while (true) {
        const line_end = std.mem.indexOf(u8, data, "\r\n") orelse return error.BootstrappingFail;
        if (!std.unicode.utf8ValidateSlice(data[0..line_end])) return error.BootstrappingFail;
        // The size is followed by extensions after a semicolon
        var size_str = data[0..line_end];
        if (std.mem.indexOfScalar(u8, size_str, ';')) |semicolon| size_str = size_str[0..semicolon];
        const size = std.fmt.parseInt(usize, std.mem.trim(u8, size_str, " \t"), 16) catch return error.BootstrappingFail;
        data = data[line_end + 2 ..];
        if (size == 0) return out.toOwnedSlice(gpa);
        if (data.len < size or data.len - size < 2) return error.BootstrappingFail;
        try out.appendSlice(gpa, data[0..size]);
        data = data[size + 2 ..];
    }
}

/// The body of a complete HTTP/1.1 response, allocated with `sys.allocator`.
pub fn parseResponse(response: []const u8) Error![]u8 {
    const header_end = std.mem.indexOf(u8, response, "\r\n\r\n") orelse return error.BootstrappingFail;
    const head = response[0..header_end];
    if (!std.unicode.utf8ValidateSlice(head)) return error.BootstrappingFail;
    var lines = std.mem.splitSequence(u8, head, "\r\n");
    const status_line = lines.first();
    var words = std.mem.tokenizeAny(u8, status_line, " \t\r\n");
    _ = words.next();
    const status = std.fmt.parseInt(u16, words.next() orelse return error.BootstrappingFail, 10) catch return error.BootstrappingFail;
    if (status != 200) return error.BootstrappingFail;

    var chunked = false;
    var content_length: ?usize = null;
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = line[0..colon];
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t\r\n");
        if (std.ascii.eqlIgnoreCase(name, "transfer-encoding") and std.ascii.eqlIgnoreCase(value, "chunked")) {
            chunked = true;
        } else if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            content_length = std.fmt.parseInt(usize, value, 10) catch null;
        }
    }
    const body = response[header_end + 4 ..];
    if (chunked) return decodeChunked(body);
    if (content_length) |len| {
        if (body.len < len) return error.BootstrappingFail;
        return gpa.dupe(u8, body[0..len]);
    }
    return gpa.dupe(u8, body);
}

const testing = std.testing;
const server = @import("test_server.zig");

const TOPOLOGY = "{\"isd_as\": \"1-ff00:0:111\"}";

fn okResponse(body: []const u8) ![]u8 {
    return std.fmt.allocPrint(testing.allocator, "HTTP/1.1 200 OK\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ body.len, body });
}

fn getFrom(reply: server.Reply) !struct { body: Error![]u8, captured: []server.Captured, addr: SocketAddr } {
    var s = try server.Server.start(reply, 1);
    var host_buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&host_buf);
    try s.addr.format(&w);
    const body = get(s.addr, w.buffered(), "/topology");
    return .{ .body = body, .captured = try s.finish(), .addr = s.addr };
}

test "fetch_topology" {
    const raw = try okResponse(TOPOLOGY);
    defer testing.allocator.free(raw);
    const r = try getFrom(.{ .mode = .http, .raw = raw });
    defer server.freeCaptured(r.captured);
    const body = try r.body;
    defer gpa.free(body);
    try testing.expectEqualStrings(TOPOLOGY, body);

    try testing.expect(std.mem.startsWith(u8, r.captured[0].path, "GET /topology HTTP/1.1\r\n"));
    var host_buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&host_buf);
    try r.addr.format(&w);
    var expected: [96]u8 = undefined;
    const line = try std.fmt.bufPrint(&expected, "Host: {s}\r\n", .{w.buffered()});
    try testing.expect(std.mem.indexOf(u8, r.captured[0].path, line) != null);
    try testing.expect(std.mem.indexOf(u8, r.captured[0].path, "Connection: close\r\n") != null);
}

test "fetch_topology_chunked" {
    const raw = try std.fmt.allocPrint(testing.allocator, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{s}\r\n{x}\r\n{s}\r\n0\r\n\r\n", .{ TOPOLOGY[0..5], TOPOLOGY.len - 5, TOPOLOGY[5..] });
    defer testing.allocator.free(raw);
    const r = try getFrom(.{ .mode = .http, .raw = raw });
    defer server.freeCaptured(r.captured);
    const body = try r.body;
    defer gpa.free(body);
    try testing.expectEqualStrings(TOPOLOGY, body);
}

test "fetch_topology_not_found" {
    const r = try getFrom(.{ .mode = .http, .raw = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n" });
    defer server.freeCaptured(r.captured);
    try testing.expectError(error.BootstrappingFail, r.body);
}

test "fetch_topology_nothing_listens" {
    const addr = try server.closedPort();
    try testing.expectError(error.BootstrappingFail, get(addr, "localhost", "/topology"));
}

test "fetch_topology_closes_without_response" {
    const r = try getFrom(.{ .mode = .close_at_once });
    defer server.freeCaptured(r.captured);
    try testing.expectError(error.BootstrappingFail, r.body);
}

test "http1: responses" {
    const Case = struct { raw: []const u8, expected: ?[]const u8 };
    const cases = [_]Case{
        // without a length the rest is the body
        .{ .raw = "HTTP/1.1 200 OK\r\n\r\nbody", .expected = "body" },
        .{ .raw = "HTTP/1.0 200 OK\r\nServer: x\r\n\r\n", .expected = "" },
        .{ .raw = "HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nbody and more", .expected = "body" },
        // a body that is shorter than the length
        .{ .raw = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nbody", .expected = null },
        .{ .raw = "HTTP/1.1 200 OK\r\nTRANSFER-ENCODING: Chunked\r\n\r\n4;ext=1\r\nbody\r\n0\r\n\r\n", .expected = "body" },
        // a truncated chunk, a bad size and a missing last chunk
        .{ .raw = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\nbody\r\n", .expected = null },
        .{ .raw = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nbody\r\n0\r\n\r\n", .expected = null },
        .{ .raw = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n", .expected = null },
        // no status 200, no complete header, no status
        .{ .raw = "HTTP/1.1 301 Moved\r\nLocation: x\r\n\r\n", .expected = null },
        .{ .raw = "HTTP/1.1 200 OK\r\nContent-Length: 1", .expected = null },
        .{ .raw = "HTTP/1.1\r\n\r\n", .expected = null },
        .{ .raw = "HTTP/1.1 abc OK\r\n\r\n", .expected = null },
        .{ .raw = "", .expected = null },
        .{ .raw = "\xff\xfe\r\n\r\n", .expected = null },
    };
    for (cases) |c| {
        if (c.expected) |expected| {
            const body = try parseResponse(c.raw);
            defer gpa.free(body);
            try testing.expectEqualStrings(expected, body);
        } else {
            testing.expectError(error.BootstrappingFail, parseResponse(c.raw)) catch |e| {
                std.debug.print("accepted: {s}\n", .{c.raw});
                return e;
            };
        }
    }
}
