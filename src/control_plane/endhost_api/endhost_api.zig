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

//! The endhost API as the API of the control plane (csnet: lib/control_plane/endhost_api/endhost_api.c): the networks of
//! a topology of the endhost API fetch the segments, the certificate chains and the TRCs with unary ConnectRPC calls.

const std = @import("std");
const sys = @import("../../sys.zig");
const Error = @import("../../error.zig").Error;
const Ia = @import("../../ia.zig").Ia;
const Network = @import("../network.zig").Network;
const Topology = @import("../topology.zig").Topology;
const control_plane = @import("../control_plane.zig");
const ControlPlane = control_plane.ControlPlane;
const Segments = control_plane.Segments;
const network_trcs = @import("../network_trcs.zig");
const segment = @import("../segment.zig");
const pb = @import("../protobuf.zig");
const proto = @import("proto.zig");
const CertChain = @import("../pki/cert_chain.zig").CertChain;
const Trc = @import("../pki/trc.zig").Trc;

const gpa = sys.allocator;

/// The endhost API as the API of the control plane of a topology.
pub const api: ControlPlane = .{
    .fetch_segments = fetchSegments,
    .fetch_chain = fetchChain,
    .fetch_trc = fetchTrc,
    .free_topology = freeTopology,
};

// Calls a procedure of the endhost API of a network with a request message
fn call(net: *const Network, procedure: []const u8, request: []const u8) Error![]u8 {
    return net.topology.endhost_api.?.call(procedure, request);
}

// Whether a message has a field
fn hasField(message: []const u8, field: u32) Error!bool {
    var r = pb.Reader.init(message);
    while (try r.next()) |f| {
        if (f.number == field) return true;
    }
    return false;
}

// Converts the segments of one type of a response
fn segmentsOfType(net: *const Network, response: []const u8, field: u32) Error![]@import("../../common/path_segment.zig").PathSegment {
    if (!try hasField(response, field)) return &.{};
    return segment.segmentsFromProto(net, response, field);
}

/// Fetches the up, core and down segments from `src` to `dst` with one call: each page of the response has the
/// segments of complete paths, the first page those of the most desirable ones.
pub fn fetchSegments(net: *const Network, src: Ia, dst: Ia) Error!Segments {
    var request: std.ArrayList(u8) = .empty;
    defer request.deinit(gpa);
    try proto.encodeListSegmentsRequest(&request, src.raw(), dst.raw());

    const response = try call(net, proto.LIST_SEGMENTS, request.items);
    defer gpa.free(response);

    var segments: Segments = .{};
    errdefer segments.deinit();
    segments.ups = try segmentsOfType(net, response, proto.UP_SEGMENTS);
    segments.cores = try segmentsOfType(net, response, proto.CORE_SEGMENTS);
    segments.downs = try segmentsOfType(net, response, proto.DOWN_SEGMENTS);
    return segments;
}

/// Fetches the certificate chains of an AS with a subject key ID that are valid at a time, and returns the first one
/// that the network verifies. `error.CertChainUnverified` if none of them can be verified.
pub fn fetchChain(net: *const Network, ia: Ia, subject_key_id: []const u8, now: i64) Error!CertChain {
    var request: std.ArrayList(u8) = .empty;
    defer request.deinit(gpa);
    // The chains that are valid now
    const time: u32 = @truncate(@as(u64, @bitCast(now)));
    try proto.encodeListChainsRequest(&request, ia.raw(), subject_key_id, time, time);

    const response = try call(net, proto.LIST_CHAINS, request.items);
    defer gpa.free(response);

    var result: Error = error.CertChainUnverified;
    var r = pb.Reader.init(response);
    while (try r.next()) |f| {
        if (f.number != 1) continue;
        const pb_chain = try proto.Chain.decode(try pb.Reader.expectBytes(f));
        var chain = CertChain.parse(pb_chain.as_cert, pb_chain.ca_cert) catch |e| {
            if (e == error.OutOfMemory) return e;
            result = error.CertChainUnverified;
            continue;
        };
        if (network_trcs.verifyRequestedChain(net, &chain, ia, subject_key_id, now)) return chain else |e| {
            chain.deinit();
            if (e == error.OutOfMemory) return e;
            result = e;
        }
    }
    return result;
}

/// Fetches a TRC. `error.TrcInvalid` if the endhost API does not have it.
pub fn fetchTrc(net: *const Network, isd: u16, base: u64, serial: u64) Error!Trc {
    var request: std.ArrayList(u8) = .empty;
    defer request.deinit(gpa);
    try proto.encodeGetTrcRequest(&request, isd, base, serial);

    const response = try call(net, proto.GET_TRC, request.items);
    defer gpa.free(response);

    // The endhost API answers with an empty response if it does not have the TRC
    const encoded = try proto.trcOfResponse(response);
    if (encoded.len == 0) return error.TrcInvalid;
    return Trc.parse(encoded);
}

// Frees the server of the endhost API in a topology
fn freeTopology(topology: *Topology) void {
    if (topology.endhost_api) |*server| server.deinit();
    topology.endhost_api = null;
}

test {
    _ = @import("endhost_api_tests.zig");
}
