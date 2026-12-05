//! Tests of the ConnectRPC client: the cmocka tests of csnet (tests/unit/control_plane/endhost/test_connectrpc.c),
//! against the mock endhost API (mock_server.zig).

const std = @import("std");
const sys = @import("../../sys.zig");
const Error = @import("../../error.zig").Error;
const sockaddr = @import("../../util/sockaddr.zig");
const connectrpc = @import("connectrpc.zig");
const Server = connectrpc.Server;
const mock = @import("mock_server.zig");

const testing = std.testing;
const gpa = sys.allocator;

const PROCEDURE = "/scion.endhost.v1.UnderlayService/ListUnderlays";

fn ipOf(addr: sys.HostAddr) !@import("../../addr.zig").SocketAddr {
    return sockaddr.fromRaw(addr.ptr(), addr.len);
}

test "server_init_ipv4_with_prefix" {
    var server = try Server.init("http://10.0.0.1:8080/endhost/");
    defer server.deinit();
    try testing.expectEqual(@as(usize, 1), server.addrs.len);
    try testing.expectEqual(sys.AF_INET, server.addrs[0].family());
    const addr = try ipOf(server.addrs[0]);
    try testing.expectEqual(@as(u16, 8080), addr.port);
    try testing.expect(addr.ip.eql(.{ .v4 = .{ 10, 0, 0, 1 } }));
    try testing.expectEqualStrings("10.0.0.1:8080", server.host);
    try testing.expectEqualStrings("/endhost", server.path_prefix);
}

test "server_init_ipv6_default_port" {
    var server = try Server.init("http://[::1]");
    defer server.deinit();
    try testing.expectEqual(@as(usize, 1), server.addrs.len);
    try testing.expectEqual(sys.AF_INET6, server.addrs[0].family());
    try testing.expectEqual(@as(u16, 80), (try ipOf(server.addrs[0])).port);
    try testing.expectEqualStrings("[::1]", server.host);
    try testing.expectEqualStrings("", server.path_prefix);
}

test "server_init_unix_socket" {
    var server = try Server.init("unix:/run/scion/endhost.sock");
    defer server.deinit();
    try testing.expectEqual(@as(usize, 1), server.addrs.len);
    try testing.expectEqual(sys.AF_UNIX, server.addrs[0].family());
    const un: *const sys.sockaddr_un = @ptrCast(&server.addrs[0].storage);
    try testing.expectEqualStrings("/run/scion/endhost.sock", std.mem.sliceTo(&un.path, 0));
}

test "server_init_invalid_urls" {
    try testing.expectError(error.NotSupported, Server.init("https://10.0.0.1"));
    try testing.expectError(error.AddrInvalid, Server.init("ftp://10.0.0.1"));
    try testing.expectError(error.AddrInvalid, Server.init("http://10.0.0.1:65536"));
    try testing.expectError(error.AddrInvalid, Server.init("http://[::1"));
    try testing.expectError(error.AddrInvalid, Server.init("http://"));
    try testing.expectError(error.AddrInvalid, Server.init("unix:"));
}

// A URL without a query, a fragment, user information, spaces or control characters, which the request would contain
test "server_init_invalid_characters" {
    const invalid = [_][]const u8{ "http://10.0.0.1/api?x=1", "http://10.0.0.1/api#f", "http://10.0.0.1/a b",
        "http://10.0.0.1/a\tb", "http://10.0.0.1/a\r\nX-Injected: 1", "http://10.0.0.1/a\x7f", "http://10.0.0.1:80?x=1",
        "http://10.0.0.1:80#f", "http://user@10.0.0.1:80", "http://csnet.invalid?x=1", "http://csnet.invalid#f",
        "http://csnet .invalid", "http://csnet.invalid\r\nX-Injected: 1" };
    for (invalid) |url| {
        testing.expectError(error.AddrInvalid, Server.init(url)) catch |e| {
            std.debug.print("{s}\n", .{url});
            return e;
        };
    }
}

// A name that cannot be looked up is a valid address of a server that cannot be reached, for now
test "server_init_unknown_name" {
    // The top-level domain invalid has no names, see RFC 2606
    try testing.expectError(error.ControlServiceConnectFail, Server.init("http://csnet.invalid:8080"));
    const Topology = @import("../topology.zig").Topology;
    try testing.expectError(error.ControlServiceConnectFail, Topology.fromEndhostApi("http://csnet.invalid", null));
}

// The routers of the endhost API have addresses with an IP and a port
test "parse_router_addresses" {
    const v4 = try connectrpc.parseAddress("192.0.2.1:30042", false, 0);
    try testing.expectEqual(sys.AF_INET, v4.family());
    try testing.expectEqual(@as(u16, 30042), (try ipOf(v4)).port);
    const v6 = try connectrpc.parseAddress("[2001:db8::1]:31000", false, 0);
    try testing.expectEqual(sys.AF_INET6, v6.family());
    try testing.expectEqual(@as(u16, 31000), (try ipOf(v6)).port);
    try testing.expectError(error.AddrInvalid, connectrpc.parseAddress("router:30042", false, 0));
    try testing.expectError(error.AddrInvalid, connectrpc.parseAddress("192.0.2.1", false, 0));
}

// A port has 1 to 5 digits, and an IPv6 address is in brackets, an IPv4 address not
test "parse_invalid_router_addresses" {
    const invalid = [_][]const u8{ "192.0.2.1:0", "192.0.2.1:-0", "192.0.2.1:+80", "192.0.2.1: 80", "192.0.2.1:80 ",
        "192.0.2.1:65536", "192.0.2.1:000080", "192.0.2.1:", "[192.0.2.1]:80", "::1:80", "2001:db8::1:30042",
        "[2001:db8::1]", "[2001:db8::1]:", "[2001:db8::1]x80", "[2001:db8::1]:0" };
    for (invalid) |address| {
        testing.expectError(error.AddrInvalid, connectrpc.parseAddress(address, false, 0)) catch |e| {
            std.debug.print("{s}\n", .{address});
            return e;
        };
    }
    try testing.expectEqual(@as(u16, 65535), (try ipOf(try connectrpc.parseAddress("192.0.2.1:65535", false, 0))).port);
    try testing.expectEqual(@as(u16, 80), (try ipOf(try connectrpc.parseAddress("192.0.2.1:0080", false, 0))).port);

    try testing.expectError(error.AddrInvalid, Server.init("http://10.0.0.1:0"));
    try testing.expectError(error.AddrInvalid, Server.init("http://::1"));
    try testing.expectError(error.AddrInvalid, Server.init("http://[10.0.0.1]:80"));
}

// Calls the procedure on a mock server that answers with a response, and checks the result
fn expectCall(response: ?[]const u8, unix_socket: bool, expected: Error![]const u8) !void {
    return expectCallKeepOpen(response, unix_socket, false, expected);
}

// Like `expectCall`, with a server that keeps the connection open after its response if it should
fn expectCallKeepOpen(response: ?[]const u8, unix_socket: bool, keep_open: bool, expected: Error![]const u8) !void {
    const request = [_]u8{ 0x08, 0x01 };
    const reply: mock.Reply = .{
        .path = if (unix_socket) PROCEDURE else "/api" ++ PROCEDURE,
        .request = &request,
        .response = response,
        .keep_open = keep_open,
    };
    var server_mock = try mock.MockServer.start(&.{reply}, unix_socket);
    var server = try Server.init(server_mock.url());
    const result = server.call(PROCEDURE, &request);
    server.deinit();
    try server_mock.stop();

    if (expected) |message| {
        const got = result catch |e| {
            std.debug.print("{s}: {t}\n", .{ response orelse "(none)", e });
            return e;
        };
        defer gpa.free(got);
        try testing.expectEqualStrings(message, got);
    } else |e| {
        if (result) |got| {
            defer gpa.free(got);
            std.debug.print("{s}: accepted\n", .{response orelse "(none)"});
            return error.TestUnexpectedResult;
        } else |got| {
            testing.expectEqual(e, got) catch |te| {
                std.debug.print("{s}\n", .{response orelse "(none)"});
                return te;
            };
        }
    }
}

test "call_content_length" {
    try expectCall("HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello", false, "hello");
}

test "call_chunked" {
    try expectCall("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2;ext=1\r\nlo\r\n0\r\n\r\n", false, "hello");
}

test "call_until_closed" {
    try expectCall("HTTP/1.1 200 OK\r\nContent-Type: application/proto\r\n\r\nhello", false, "hello");
}

test "call_unix_socket" {
    try expectCall("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", true, "hello");
}

test "call_error_status" {
    try expectCall("HTTP/1.1 501 Not Implemented\r\nContent-Type: application/json\r\nContent-Length: 24\r\n\r\n" ++
        "{\"code\":\"unimplemented\"}", false, error.ControlServiceError);
}

test "call_invalid_responses" {
    try expectCall("this is not http, it is some plain text of a server", false, error.ControlServiceResponseInvalid);
    try expectCall("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello", false, error.ControlServiceResponseInvalid);
    try expectCall("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nhello\r\n0\r\n\r\n", false, error.ControlServiceResponseInvalid);
}

// A server that keeps the connection open after its response, which ends with its length or its last chunk
test "call_connection_kept_open" {
    try expectCallKeepOpen("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", false, true, "hello");
    try expectCallKeepOpen("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", false, true, "");
    try expectCallKeepOpen("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", false, true, "hello");
    try expectCallKeepOpen("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2\r\nlo\r\n0\r\n" ++
        "Trailer: 1\r\n\r\n", false, true, "hello");
    try expectCallKeepOpen("HTTP/1.1 501 Not Implemented\r\nContent-Length: 24\r\n\r\n{\"code\":\"unimplemented\"}", false, true, error.ControlServiceError);
}

// A response is parsed as in csnet: the status code follows "HTTP/1.", Content-Length is a number of strtoull with
// trailing spaces or tabs, the last one counts, and Transfer-Encoding is chunked if it contains "chunked". The size of
// a chunk is a hexadecimal number of strtoull, followed by anything until its line ends.
test "call_responses_parsed_as_csnet" {
    const ok = [_][2][]const u8{
        .{ "HTTP/1.1 200\r\nContent-Length: 5\r\n\r\nhello", "hello" },
        .{ "HTTP/1.0 200 OK\r\nContent-Length: 005\r\n\r\nhello", "hello" },
        .{ "HTTP/1.1 200 OK\r\nTransfer-Encoding: , Chunked\r\n\r\nA;a=b\r\nhello, you\r\n0\r\n\r\n", "hello, you" },
        .{ "HTTP/1.1 2000 OK\r\nContent-Length: 5\r\n\r\nhello", "hello" },
        .{ "HTTP/1.1 200OK\r\nContent-Length: 5\r\n\r\nhello", "hello" },
        .{ "HTTP/1.9 200 OK\r\nContent-Length: 5\r\n\r\nhello", "hello" },
        .{ "HTTP/1.1 200 OK\r\nContent-Length:   \r\n\r\nhello", "" },
        .{ "HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\nhello", "hello" },
        .{ "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 4\r\n\r\nhello", "hell" },
        // Not a Content-Length, so the body ends with the connection
        .{ "HTTP/1.1 200 OK\r\nContent-Length : 5\r\n\r\nhello", "hello" },
        .{ "HTTP/1.1 200 OK\r\nno colon\r\n\r\nhello", "hello" },
        .{ "HTTP/1.1 200 OK\r\nTransfer-Encoding:\r\n\r\nhello", "hello" },
        .{ "HTTP/1.1 200 OK\r\nTransfer-Encoding: notchunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", "hello" },
        .{ "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n5\r\nhello\r\n0\r\n\r\n", "hello" },
        .{ "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", "hello" },
        .{ "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n 5\r\nhello\r\n0\r\n\r\n", "hello" },
        .{ "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0x5\r\nhello\r\n0\r\n\r\n", "hello" },
        .{ "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n", "hello" },
        .{ "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5x\r\nhello\r\n0\r\n\r\n", "hello" },
        .{ "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n-0\r\n\r\n", "hello" },
        .{ "HTTP/1.1 200 OK\r\nContent-Length:5\r\nContent-Length: 5 \t\r\n\r\nhello", "hello" },
        .{ "HTTP/1.1 200 OK\r\nTRANSFER-ENCODING: chunked\r\nContent-Length: 1\r\n\r\n5 ;a\r\nhello\r\n00\r\n\r\n", "hello" },
    };
    for (ok) |case| try expectCall(case[0], false, case[1]);

    // The status code is not 200
    try expectCall("HTTP/1.1 20 OK\r\nContent-Length: 5\r\n\r\nhello", false, error.ControlServiceError);
    try expectCall("HTTP/1.1  200 OK\r\nContent-Length: 5\r\n\r\nhello", false, error.ControlServiceError);
    const invalid = [_][]const u8{
        "HTTP/2 200 OK\r\nContent-Length: 5\r\n\r\nhello",
        "HTTP/1.1 200 OK\nContent-Length: 5\n\nhello",
        // A Content-Length beyond the body, or followed by something else than spaces or tabs
        "HTTP/1.1 200 OK\r\nContent-Length: -5\r\n\r\nhello",
        "HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999\r\n\r\nhello",
        "HTTP/1.1 200 OK\r\nContent-Length: 0x5\r\n\r\nhello",
        "HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\n\r\nhello",
        "HTTP/1.1 200 OK\r\nContent-Length: 5 5\r\n\r\nhello",
        // A chunk without a size, one larger than the body, and no end of the trailer section
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\r\nhello\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nfffffffffffffffff\r\nhello\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n",
    };
    for (invalid) |response| try expectCall(response, false, error.ControlServiceResponseInvalid);
}

test "call_closed_without_answer" {
    try expectCall(null, false, error.ControlServiceRequestFail);
}

// A host with several addresses, of which the first one does not accept connections
test "call_second_address" {
    const response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    var server_mock = try mock.MockServer.start(&.{.{ .path = "/api" ++ PROCEDURE, .response = response }}, false);
    var server = try Server.init(server_mock.url());
    try testing.expectEqual(@as(usize, 1), server.addrs.len);
    const addrs = try gpa.alloc(sys.HostAddr, 2);
    const closed = sockaddr.toRaw(try @import("../test_server.zig").closedPort());
    addrs[0] = .{ .storage = std.mem.zeroes(sys.sockaddr_storage), .len = closed.len };
    @memcpy(@as([*]u8, @ptrCast(&addrs[0].storage))[0..closed.len], @as([*]const u8, @ptrCast(closed.ptr()))[0..closed.len]);
    addrs[1] = server.addrs[0];
    gpa.free(server.addrs);
    server.addrs = addrs;

    const result = server.call(PROCEDURE, &.{});
    server.deinit();
    try server_mock.stop();
    const message = try result;
    defer gpa.free(message);
    try testing.expectEqualStrings("hello", message);
}

test "call_not_reachable" {
    // Nothing listens on the port after the listening socket is closed
    const addr = try @import("../test_server.zig").closedPort();
    var buf: [64]u8 = undefined;
    var server = try Server.init(try std.fmt.bufPrint(&buf, "http://127.0.0.1:{d}", .{addr.port}));
    defer server.deinit();
    try testing.expectError(error.ControlServiceConnectFail, server.call(PROCEDURE, &.{}));
}
