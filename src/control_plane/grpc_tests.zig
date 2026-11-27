//! Tests of the gRPC client against a fake control service (test_server.zig).

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const grpc = @import("grpc.zig");
const server = @import("test_server.zig");
const proto = @import("proto.zig");

const testing = std.testing;
const gpa = sys.allocator;

const gzip_hello = [_]u8{
    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8,
    0x40, 0x27, 0x01, 0xe3, 0x51, 0x3d, 0x8d, 0x17, 0x00, 0x00, 0x00,
};

fn call(reply: server.Reply, request: []const u8) !struct { response: Error!grpc.Response, captured: []server.Captured } {
    var s = try server.Server.start(reply, 1);
    const response = grpc.unaryCall(s.addr, proto.SEGMENTS_PATH, request);
    const captured = try s.finish();
    return .{ .response = response, .captured = captured };
}

fn expectOk(reply: server.Reply, expected_status: ?i32, expected_message: []const u8) !void {
    const r = try call(reply, "request");
    defer server.freeCaptured(r.captured);
    var response = try r.response;
    defer response.deinit();
    try testing.expectEqual(expected_status, response.status);
    try testing.expectEqualSlices(u8, expected_message, response.message);
    try testing.expectEqual(@as(usize, 1), r.captured.len);
    try testing.expectEqualStrings(proto.SEGMENTS_PATH, r.captured[0].path);
    try testing.expectEqualStrings("request", r.captured[0].message);
}

test "grpc: a unary call" {
    try expectOk(.{ .message = "the response" }, 0, "the response");
}

test "grpc: an empty response" {
    try expectOk(.{ .message = "" }, 0, "");
}

test "grpc: the status of the call" {
    try expectOk(.{ .status = 2 }, 2, "");
    try expectOk(.{ .status = 14 }, 14, "");
}

test "grpc: a response without grpc-status" {
    try expectOk(.{ .status = null, .message = "data" }, null, "data");
}

test "grpc: Huffman coded headers and the dynamic table" {
    try expectOk(.{ .message = "coded", .huffman = true, .status = 5 }, 5, "coded");
}

test "grpc: a trailers only response" {
    try expectOk(.{ .trailers_only = true, .status = 2 }, 2, "");
    try expectOk(.{ .trailers_only = true, .status = null }, null, "");
}

test "grpc: header blocks with a CONTINUATION frame and padded DATA frames" {
    var message: [3000]u8 = undefined;
    for (&message, 0..) |*b, i| b.* = @truncate(i * 7);
    try expectOk(.{ .message = &message, .fragmented = true }, 0, &message);
}

test "grpc: a response that needs window updates" {
    // more than the 65535 bytes of the initial window: the server waits for the client to give capacity back
    const message = try testing.allocator.alloc(u8, 200_000);
    defer testing.allocator.free(message);
    for (message, 0..) |*b, i| b.* = @truncate(i * 31 + i / 256);
    try expectOk(.{ .message = message }, 0, message);
}

test "grpc: a gzip compressed response" {
    try expectOk(.{ .message = &gzip_hello, .compressed = true }, 0, "hello hello hello hello");
}

test "grpc: an invalid compressed response" {
    const r = try call(.{ .message = &.{ 1, 2, 3 }, .compressed = true }, "request");
    defer server.freeCaptured(r.captured);
    try testing.expectError(error.ControlServiceResponseInvalid, r.response);
}

test "grpc: nothing listens" {
    const addr = try server.closedPort();
    try testing.expectError(error.ControlServiceConnectFail, grpc.unaryCall(addr, proto.SEGMENTS_PATH, "x"));
}

test "grpc: the server closes the connection" {
    var s = try server.Server.start(.{ .mode = .close_at_once }, 1);
    try testing.expectError(error.ControlServiceRequestFail, grpc.unaryCall(s.addr, proto.SEGMENTS_PATH, "x"));
    server.freeCaptured(try s.finish());
}

test "grpc: the server does not speak HTTP/2" {
    var s = try server.Server.start(.{ .mode = .garbage }, 1);
    try testing.expectError(error.ControlServiceRequestFail, grpc.unaryCall(s.addr, proto.SEGMENTS_PATH, "x"));
    server.freeCaptured(try s.finish());
}

test "grpc: the request has to fit into a frame" {
    var big: [20000]u8 = undefined;
    @memset(&big, 'x');
    var s = try server.Server.start(.{ .mode = .close_at_once }, 1);
    try testing.expectError(error.ControlServiceRequestFail, grpc.unaryCall(s.addr, proto.SEGMENTS_PATH, &big));
    server.freeCaptured(try s.finish());
}

test "grpc: decode message" {
    // a message with framing
    const m1 = try grpc.decodeMessage(&.{ 0, 0, 0, 0, 3, 'a', 'b', 'c' });
    defer gpa.free(m1);
    try testing.expectEqualStrings("abc", m1);
    // less than the header: empty
    const m2 = try grpc.decodeMessage(&.{ 0, 0, 0 });
    defer gpa.free(m2);
    try testing.expectEqual(@as(usize, 0), m2.len);
    // the length cuts the data, a length that is longer than the data does not matter
    const m3 = try grpc.decodeMessage(&.{ 0, 0, 0, 0, 2, 'a', 'b', 'c' });
    defer gpa.free(m3);
    try testing.expectEqualStrings("ab", m3);
    const m4 = try grpc.decodeMessage(&.{ 0, 0, 0, 1, 0, 'a', 'b', 'c' });
    defer gpa.free(m4);
    try testing.expectEqualStrings("abc", m4);

    // gzip of "hello hello hello hello", made with `gzip -9 -n`
    var framed: [5 + gzip_hello.len]u8 = undefined;
    framed[0] = 1;
    std.mem.writeInt(u32, framed[1..5], gzip_hello.len, .big);
    @memcpy(framed[5..], &gzip_hello);
    const m5 = try grpc.decodeMessage(&framed);
    defer gpa.free(m5);
    try testing.expectEqualStrings("hello hello hello hello", m5);

    // A compressed message that is not gzip is invalid
    try testing.expectError(error.ControlServiceResponseInvalid, grpc.decodeMessage(&.{ 1, 0, 0, 0, 3, 1, 2, 3 }));
}
