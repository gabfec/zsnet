//! Tests of the ConnectRPC client: the cmocka tests of csnet (tests/unit/control_plane/endhost_api/test_connectrpc.c),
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
    var server = try Server.init("http://10.0.0.1:8080/endhost/", null);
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
    var server = try Server.init("http://[::1]", null);
    defer server.deinit();
    try testing.expectEqual(@as(usize, 1), server.addrs.len);
    try testing.expectEqual(sys.AF_INET6, server.addrs[0].family());
    try testing.expectEqual(@as(u16, 80), (try ipOf(server.addrs[0])).port);
    try testing.expectEqualStrings("[::1]", server.host);
    try testing.expectEqualStrings("", server.path_prefix);
}

test "server_init_invalid_urls" {
    try testing.expectError(error.AddrInvalid, Server.init("ftp://10.0.0.1", null));
    try testing.expectError(error.AddrInvalid, Server.init("http://10.0.0.1:65536", null));
    try testing.expectError(error.AddrInvalid, Server.init("http://[::1", null));
    try testing.expectError(error.AddrInvalid, Server.init("http://", null));
    try testing.expectError(error.AddrInvalid, Server.init("unix:/run/scion/endhost.sock", null));
}

// A URL without a query, a fragment, user information, spaces or control characters, which the request would contain
test "server_init_invalid_characters" {
    const invalid = [_][]const u8{ "http://10.0.0.1/api?x=1", "http://10.0.0.1/api#f", "http://10.0.0.1/a b",
        "http://10.0.0.1/a\tb", "http://10.0.0.1/a\r\nX-Injected: 1", "http://10.0.0.1/a\x7f", "http://10.0.0.1:80?x=1",
        "http://10.0.0.1:80#f", "http://user@10.0.0.1:80", "http://csnet.invalid?x=1", "http://csnet.invalid#f",
        "http://csnet .invalid", "http://csnet.invalid\r\nX-Injected: 1" };
    for (invalid) |url| {
        testing.expectError(error.AddrInvalid, Server.init(url, null)) catch |e| {
            std.debug.print("{s}\n", .{url});
            return e;
        };
    }
}

// A name that cannot be looked up is a valid address of a server that cannot be reached, for now
test "server_init_unknown_name" {
    // The top-level domain invalid has no names, see RFC 2606
    try testing.expectError(error.ControlServiceConnectFail, Server.init("http://csnet.invalid:8080", null));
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

    try testing.expectError(error.AddrInvalid, Server.init("http://10.0.0.1:0", null));
    try testing.expectError(error.AddrInvalid, Server.init("http://::1", null));
    try testing.expectError(error.AddrInvalid, Server.init("http://[10.0.0.1]:80", null));
}

// Calls the procedure on a mock server that answers with a response, and checks the result
fn expectCall(response: ?[]const u8, expected: Error![]const u8) !void {
    return expectCallKeepOpen(response, false, expected);
}

// Like `expectCall`, with a server that keeps the connection open after its response if it should
fn expectCallKeepOpen(response: ?[]const u8, keep_open: bool, expected: Error![]const u8) !void {
    const request = [_]u8{ 0x08, 0x01 };
    const reply: mock.Reply = .{
        .path = "/api" ++ PROCEDURE,
        .request = &request,
        .response = response,
        .keep_open = keep_open,
    };
    var server_mock = try mock.MockServer.start(&.{reply});
    var server = try Server.init(server_mock.url(), null);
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
    try expectCall("HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello", "hello");
}

test "call_chunked" {
    try expectCall("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2;ext=1\r\nlo\r\n0\r\n\r\n", "hello");
}

test "call_until_closed" {
    try expectCall("HTTP/1.1 200 OK\r\nContent-Type: application/proto\r\n\r\nhello", "hello");
}

test "call_error_status" {
    try expectCall("HTTP/1.1 501 Not Implemented\r\nContent-Type: application/json\r\nContent-Length: 24\r\n\r\n" ++
        "{\"code\":\"unimplemented\"}", error.ControlServiceError);
}

test "call_invalid_responses" {
    try expectCall("this is not http, it is some plain text of a server", error.ControlServiceResponseInvalid);
    try expectCall("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello", error.ControlServiceResponseInvalid);
    try expectCall("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nhello\r\n0\r\n\r\n", error.ControlServiceResponseInvalid);
}

// A server that keeps the connection open after its response, which ends with its length or its last chunk
test "call_connection_kept_open" {
    try expectCallKeepOpen("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", true, "hello");
    try expectCallKeepOpen("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", true, "");
    try expectCallKeepOpen("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", true, "hello");
    try expectCallKeepOpen("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2\r\nlo\r\n0\r\n" ++
        "Trailer: 1\r\n\r\n", true, "hello");
    try expectCallKeepOpen("HTTP/1.1 501 Not Implemented\r\nContent-Length: 24\r\n\r\n{\"code\":\"unimplemented\"}", true, error.ControlServiceError);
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
    for (ok) |case| try expectCall(case[0], case[1]);

    // The status code is not 200
    try expectCall("HTTP/1.1 20 OK\r\nContent-Length: 5\r\n\r\nhello", error.ControlServiceError);
    try expectCall("HTTP/1.1  200 OK\r\nContent-Length: 5\r\n\r\nhello", error.ControlServiceError);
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
    for (invalid) |response| try expectCall(response, error.ControlServiceResponseInvalid);
}

test "call_closed_without_answer" {
    try expectCall(null, error.ControlServiceRequestFail);
}

// A host with several addresses, of which the first one does not accept connections
test "call_second_address" {
    const response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    var server_mock = try mock.MockServer.start(&.{.{ .path = "/api" ++ PROCEDURE, .response = response }});
    var server = try Server.init(server_mock.url(), null);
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
    var server = try Server.init(try std.fmt.bufPrint(&buf, "http://127.0.0.1:{d}", .{addr.port}), null);
    defer server.deinit();
    try testing.expectError(error.ControlServiceConnectFail, server.call(PROCEDURE, &.{}));
}

// ---- https (csnet ee1506f), against the mock endhost API over TLS with the certificates of tests/testdata/tls

const tls_dir = mock.TLS_DIR;

extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;
extern "c" fn unsetenv(name: [*:0]const u8) c_int;

// The default port of an https URL is 443, and the certificate of the server is verified for its host, without the
// brackets of an IPv6 address
test "server_init_https" {
    var server = try Server.init("https://10.0.0.1/endhost/", tls_dir ++ "/ca.pem");
    try testing.expectEqual(@as(usize, 1), server.addrs.len);
    try testing.expectEqual(@as(u16, 443), (try ipOf(server.addrs[0])).port);
    try testing.expectEqualStrings("10.0.0.1", server.host);
    try testing.expectEqualStrings("/endhost", server.path_prefix);
    try testing.expect(server.tls != null);
    try testing.expectEqualStrings("10.0.0.1", server.tls_name.?);
    server.deinit();

    server = try Server.init("https://[::1]:8443", tls_dir ++ "/ca.pem");
    try testing.expectEqual(@as(u16, 8443), (try ipOf(server.addrs[0])).port);
    try testing.expectEqualStrings("[::1]:8443", server.host);
    try testing.expectEqualStrings("::1", server.tls_name.?);
    server.deinit();

    server = try Server.init("https://localhost:8443/api", tls_dir ++ "/ca.pem");
    try testing.expectEqualStrings("localhost", server.tls_name.?);
    server.deinit();

    // An http URL does not use TLS, nor the file of CA certificates
    server = try Server.init("http://10.0.0.1", "/nonexistent/ca.pem");
    try testing.expect(server.tls == null);
    try testing.expect(server.tls_name == null);
    server.deinit();

    try testing.expectError(error.AddrInvalid, Server.init("https://10.0.0.1:0", null));
    try testing.expectError(error.AddrInvalid, Server.init("https://", null));
    try testing.expectError(error.AddrInvalid, Server.init("https://10.0.0.1/a?b", null));
}

// Sets SSL_CERT_FILE, or unsets it if the value is null, and returns a copy of its previous value
fn setSslCertFile(value: ?[*:0]const u8) !?[:0]u8 {
    const previous: ?[:0]u8 = if (sys.getenv("SSL_CERT_FILE")) |p| try gpa.dupeSentinel(u8, std.mem.span(p), 0) else null;
    if (value) |v| {
        try testing.expectEqual(@as(c_int, 0), setenv("SSL_CERT_FILE", v, 1));
    } else {
        try testing.expectEqual(@as(c_int, 0), unsetenv("SSL_CERT_FILE"));
    }
    return previous;
}

fn restoreSslCertFile(previous: ?[:0]u8) void {
    if (setSslCertFile(if (previous) |p| p.ptr else null) catch null) |p| gpa.free(p);
    if (previous) |p| gpa.free(p);
}

// A file of CA certificates that cannot be read is not found, and one without a certificate is not a valid setup
test "server_init_https_ca_files" {
    try testing.expectError(error.FileNotFound, Server.init("https://10.0.0.1", "/nonexistent/ca.pem"));
    try testing.expectError(error.FileNotFound, Server.init("https://10.0.0.1", tls_dir));
    try testing.expectError(error.TlsSetupFail, Server.init("https://10.0.0.1", tls_dir ++ "/server.key"));
    try testing.expectError(error.TlsSetupFail, Server.init("https://10.0.0.1", tls_dir ++ "/generate.sh"));

    // The CA certificates of the system are those of SSL_CERT_FILE if it is set
    const previous = try setSslCertFile("/nonexistent/ca.pem");
    defer restoreSslCertFile(previous);
    try testing.expectError(error.FileNotFound, Server.init("https://10.0.0.1", null));
    if (try setSslCertFile(tls_dir ++ "/ca.pem")) |p| gpa.free(p);
    var server = try Server.init("https://10.0.0.1", null);
    server.deinit();
}

// Calls the procedure on a mock server over TLS, which presents a certificate, at a host of the loopback interface,
// with the CA certificates of a file of the test data, or of the system if it is null
fn callTls(reply: mock.Reply, cert: []const u8, host: []const u8, ca: ?[]const u8) !Error![]u8 {
    var server_mock = try mock.MockServer.startTls(&.{reply}, cert);
    var url_buf: [128]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "https://{s}:{d}/api", .{ host, server_mock.port });
    var ca_buf: [128]u8 = undefined;
    const ca_path: ?[]const u8 = if (ca) |c| try std.fmt.bufPrint(&ca_buf, tls_dir ++ "/{s}", .{c}) else null;
    var server = try Server.init(url, ca_path);
    const result = server.call(PROCEDURE, &.{});
    server.deinit();
    try server_mock.stop();
    return result;
}

// Calls the procedure over TLS with the test CA, and checks the message of the response
fn expectCallTls(reply: mock.Reply, host: []const u8, expected: []const u8) !void {
    const message = try (try callTls(reply, "server.pem", host, "ca.pem"));
    defer gpa.free(message);
    try testing.expectEqualStrings(expected, message);
}

// The certificate of the server is valid for its name, localhost, and its IP address, 127.0.0.1
test "call_https" {
    var reply: mock.Reply = .{ .path = "/api" ++ PROCEDURE, .response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello" };
    try expectCallTls(reply, "localhost", "hello");
    try expectCallTls(reply, "127.0.0.1", "hello");
    reply.response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2\r\nlo\r\n0\r\n\r\n";
    try expectCallTls(reply, "localhost", "hello");
}

// A server whose certificate a CA of the client did not sign, or is for another name or IP address, is rejected
test "call_https_rejects_server" {
    const reply: mock.Reply = .{ .path = "/api" ++ PROCEDURE, .response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", .rejected = true };
    try testing.expectError(error.ControlServiceConnectFail, try callTls(reply, "server.pem", "localhost", "other_ca.pem"));
    try testing.expectError(error.ControlServiceConnectFail, try callTls(reply, "wrong_name.pem", "localhost", "ca.pem"));
    try testing.expectError(error.ControlServiceConnectFail, try callTls(reply, "wrong_name.pem", "127.0.0.1", "ca.pem"));
}

// Without a file of CA certificates, those of SSL_CERT_FILE verify the server
test "call_https_system_cas" {
    var reply: mock.Reply = .{ .path = "/api" ++ PROCEDURE, .response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello" };
    const previous = try setSslCertFile(tls_dir ++ "/ca.pem");
    defer restoreSslCertFile(previous);
    const message = try (try callTls(reply, "server.pem", "localhost", null));
    try testing.expectEqual(@as(usize, 5), message.len);
    gpa.free(message);

    if (try setSslCertFile(tls_dir ++ "/other_ca.pem")) |p| gpa.free(p);
    reply.rejected = true;
    try testing.expectError(error.ControlServiceConnectFail, try callTls(reply, "server.pem", "localhost", null));
}

// A server that keeps the TLS connection open after its response, which ends with its length or its last chunk
test "call_https_connection_kept_open" {
    var reply: mock.Reply = .{ .path = "/api" ++ PROCEDURE, .response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", .keep_open = true };
    try expectCallTls(reply, "localhost", "hello");
    reply.response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    try expectCallTls(reply, "localhost", "hello");
}

// A body that ends with the connection is complete over TLS only with close_notify, as an attacker could otherwise
// truncate it, while a body with a length does not need it
test "call_https_close_notify" {
    var reply: mock.Reply = .{ .path = "/api" ++ PROCEDURE, .response = "HTTP/1.1 200 OK\r\nContent-Type: application/proto\r\n\r\nhello" };
    try expectCallTls(reply, "localhost", "hello");
    reply.no_close_notify = true;
    try testing.expectError(error.ControlServiceResponseInvalid, try callTls(reply, "server.pem", "localhost", "ca.pem"));
    reply.response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    try expectCallTls(reply, "localhost", "hello");
}
