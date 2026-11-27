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

//! A unary gRPC call over cleartext HTTP/2 (csnet: lib/util/http2_rpc.c, which uses nghttp2). NET owns this file and
//! `http2.zig`, `hpack.zig`, `huffman.zig`; only the declarations here are the contract with the rest.

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const SocketAddr = @import("../addr.zig").SocketAddr;
const hpack = @import("hpack.zig");
const http2 = @import("http2.zig");
const inflate = @import("inflate.zig");

const gpa = sys.allocator;

/// The result of a unary call.
pub const Response = struct {
    /// The `grpc-status` of the call, null if the server did not send one.
    status: ?i32,
    /// The (decompressed) protobuf message without the gRPC framing, allocated with `sys.allocator`.
    message: []u8,

    pub fn deinit(self: *Response) void {
        gpa.free(self.message);
        self.message = &.{};
    }
};

/// Calls the method `path` (for example "/proto.control_plane.v1.SegmentLookupService/Segments") of the gRPC server at
/// `addr` with the protobuf message `request`. `error.ControlServiceConnectFail` if the connection fails,
/// `error.ControlServiceRequestFail` for a failure of the HTTP/2 exchange (also a timeout, the call may take 5 s in
/// total); a gRPC status that is not OK is reported in the response, not as an error. The request has to be smaller
/// than 16 KB.
pub fn unaryCall(addr: SocketAddr, path: []const u8, request: []const u8) Error!Response {
    const deadline = sys.monotonicMs() + http2.TIMEOUT_MS;
    var conn = try http2.Connection.connect(addr, deadline);
    defer conn.close();

    // "ip:port" or "[ip]:port"
    var authority_buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&authority_buf);
    addr.format(&w) catch return error.ControlServiceRequestFail;

    // The message with the gRPC framing: the compression flag and the length of the message
    const framed = try gpa.alloc(u8, request.len + 5);
    defer gpa.free(framed);
    framed[0] = 0;
    std.mem.writeInt(u32, framed[1..5], @intCast(request.len), .big);
    @memcpy(framed[5..], request);

    var response = try http2.post(&conn, .{
        .authority = w.buffered(),
        .path = path,
        .headers = &.{
            .{ .name = "te", .value = "trailers" },
            .{ .name = "content-type", .value = "application/grpc+proto" },
            .{ .name = "grpc-accept-encoding", .value = "identity, deflate, gzip" },
            .{ .name = "user-agent", .value = "grpc-zsnet/custom" },
        },
        .body = framed,
    });
    defer response.deinit();

    return .{ .status = response.grpc_status, .message = try decodeMessage(response.body) };
}

/// Removes the gRPC framing (the compression flag and the length) and inflates the message if it is compressed; an
/// empty body (for example for an error status) results in an empty message. The result is allocated with
/// `sys.allocator`.
pub fn decodeMessage(data: []const u8) Error![]u8 {
    if (data.len < 5) return gpa.alloc(u8, 0);
    const compressed = data[0] == 1;
    const len = std.mem.readInt(u32, data[1..5], .big);
    const payload = data[5..][0..@min(data.len - 5, len)];
    if (!compressed) return gpa.dupe(u8, payload);
    return inflate.gunzip(payload) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.InflateInvalid => error.ControlServiceResponseInvalid,
    };
}

test {
    _ = @import("grpc_tests.zig");
}
