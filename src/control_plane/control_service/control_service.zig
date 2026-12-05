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

//! The control service as the API of the control plane (csnet: lib/control_plane/control_service/control_service.c):
//! the networks of a topology file fetch the segments, the certificate chains and the TRCs from the control service of
//! the local AS with gRPC calls (`../grpc.zig`).

const std = @import("std");
const sys = @import("../../sys.zig");
const Error = @import("../../error.zig").Error;
const Ia = @import("../../ia.zig").Ia;
const SocketAddr = @import("../../addr.zig").SocketAddr;
const Network = @import("../network.zig").Network;
const control_plane = @import("../control_plane.zig");
const ControlPlane = control_plane.ControlPlane;
const Segments = control_plane.Segments;
const network_trcs = @import("../network_trcs.zig");
const segment = @import("../segment.zig");
const grpc = @import("../grpc.zig");
const proto = @import("../proto.zig");
const pb = @import("../protobuf.zig");
const PathSegment = @import("../../common/path_segment.zig").PathSegment;
const freeSegments = @import("../../common/path_segment.zig").freeSegments;
const CertChain = @import("../pki/cert_chain.zig").CertChain;
const Trc = @import("../pki/trc.zig").Trc;

const gpa = sys.allocator;

/// The control service as the API of the control plane of a topology.
pub const api: ControlPlane = .{
    .fetch_segments = fetchSegments,
    .fetch_chain = fetchChain,
    .fetch_trc = fetchTrc,
};

/// The gRPC status code `UNKNOWN`, which the control service returns if there is no segment to a non-core AS.
const GRPC_STATUS_UNKNOWN: i32 = 2;

/// The up, core and down segments to look up, as (source, destination) pairs; null if no such segment is needed.
pub const SplitSegments = struct {
    up: ?Pair = null,
    core: ?Pair = null,
    down: ?Pair = null,

    pub const Pair = struct { src: Ia, dst: Ia };
};

/// Decides which segment types a path from `src` to `dst` needs and between which ASes (the wildcard IA is used for
/// the core of an ISD). Depending on the case, not all segments are needed:
///
/// 1. Source and destination are in the same AS: an empty path, no segments.
/// 2. Source and destination are core ASes: `[(src to dst, CORE)]`
/// 3. Same ISD, only the source is a core AS: `[(src to dst_wildcard, CORE), (dst_wildcard to dst, DOWN)]`
/// 4. Same ISD, only the destination is a core AS: `[(src to dst_wildcard, UP), (dst_wildcard to dst, CORE)]`
/// 5. Same ISD, neither is a core AS:
///    `[(src to src_wildcard, UP), (src_wildcard to dst_wildcard, CORE), (dst_wildcard to dst, DOWN)]`
/// 6. Different ISDs, only the source is a core AS: `[(src to dst_wildcard, CORE), (dst_wildcard to dst, DOWN)]`
/// 7. Different ISDs, only the destination is a core AS: `[(src to src_wildcard, UP), (src_wildcard to dst, CORE)]`
/// 8. Different ISDs, neither is a core AS:
///    `[(src to src_wildcard, UP), (src_wildcard to dst_wildcard, CORE), (dst_wildcard to dst, DOWN)]`
pub fn splitSegments(src: Ia, src_is_core: bool, dst: Ia, dst_is_core: bool) Error!SplitSegments {
    const Pair = SplitSegments.Pair;
    if (src == dst) return .{};

    if (src_is_core and dst_is_core) {
        return .{ .core = Pair{ .src = src, .dst = dst } };
    }

    if (src.isd() == dst.isd()) {
        const wildcard = src.toWildcard();
        if (src_is_core) {
            return .{ .core = Pair{ .src = src, .dst = wildcard }, .down = Pair{ .src = wildcard, .dst = dst } };
        } else if (dst_is_core) {
            return .{ .up = Pair{ .src = src, .dst = wildcard }, .core = Pair{ .src = wildcard, .dst = dst } };
        }
        return .{
            .up = Pair{ .src = src, .dst = wildcard },
            .core = Pair{ .src = wildcard, .dst = wildcard },
            .down = Pair{ .src = wildcard, .dst = dst },
        };
    }

    if (src_is_core) {
        const dst_wildcard = dst.toWildcard();
        return .{ .core = Pair{ .src = src, .dst = dst_wildcard }, .down = Pair{ .src = dst_wildcard, .dst = dst } };
    } else if (dst_is_core) {
        const src_wildcard = src.toWildcard();
        return .{ .up = Pair{ .src = src, .dst = src_wildcard }, .core = Pair{ .src = src_wildcard, .dst = dst } };
    }
    const src_wildcard = src.toWildcard();
    const dst_wildcard = dst.toWildcard();
    return .{
        .up = Pair{ .src = src, .dst = src_wildcard },
        .core = Pair{ .src = src_wildcard, .dst = dst_wildcard },
        .down = Pair{ .src = dst_wildcard, .dst = dst },
    };
}

/// The error for a gRPC status code that is not 0. The status code is null if the server did not send one.
pub fn grpcStatusToError(status: ?i32) Error {
    return if (status == null) error.ControlServiceRequestFail else error.ControlServiceError;
}

fn request(cs_addr: SocketAddr, src: Ia, dst: Ia) Error!grpc.Response {
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(gpa);
    try (proto.SegmentsRequest{ .src_isd_as = src.raw(), .dst_isd_as = dst.raw() }).encode(&req);
    return grpc.unaryCall(cs_addr, proto.SEGMENTS_PATH, req.items);
}

fn lookupWith(cs_addr: SocketAddr, src: Ia, dst: Ia, net: ?*const Network) Error![]PathSegment {
    var response = try request(cs_addr, src, dst);
    defer response.deinit();
    if (response.status != 0) return grpcStatusToError(response.status);
    // The response has the segments of one type, like csnet only the first entry of the map is used
    const group = (try proto.firstSegmentsGroup(response.message)) orelse return &.{};
    return segment.segmentsFromProto(net, group.segments, 1);
}

/// `pathSegmentsLookup` for the control service at `cs_addr`, without verifying the segments.
pub fn lookupAt(cs_addr: SocketAddr, src: Ia, dst: Ia) Error![]PathSegment {
    return lookupWith(cs_addr, src, dst, null);
}

/// Asks the control service of the network for the segments between `src` and `dst`. If the network has TRCs, the
/// segments that cannot be verified against them are left out. The result is a slice allocated with
/// `sys.allocator`; free it with `path_segment.freeSegments`.
pub fn pathSegmentsLookup(net: *const Network, src: Ia, dst: Ia) Error![]PathSegment {
    return lookupWith(net.topology.cs_addr, src, dst, net);
}

/// Determines whether the destination AS is a core AS by making a segment lookup to the control service at `cs_addr`:
///
/// 1. `src` and `dst` are in different ISDs: if a direct lookup `wildcard(src)->dst` succeeds, then `dst` is a core
///    AS, else it is not.
/// 2. `src` and `dst` are in the same ISD: a direct lookup `wildcard(src)->dst` should always succeed. If the type of
///    the segments is core, `dst` is a core AS, otherwise it is not. If there are no segments, `dst` is a core AS.
pub fn dstCoreCheckAt(cs_addr: SocketAddr, src: Ia, dst: Ia) Error!bool {
    const single_isd = src.isd() == dst.isd();
    var response = try request(cs_addr, src.toWildcard(), dst);
    defer response.deinit();

    if (single_isd) {
        if (response.status != 0) return grpcStatusToError(response.status);
        const group = (try proto.firstSegmentsGroup(response.message)) orelse {
            // If it succeeds, i.e. status code 0, but has no segments, it has to be core. Non-core always needs at
            // least one segment otherwise it's disconnected, which can't be.
            return true;
        };
        return group.key == proto.SEGMENT_TYPE_CORE;
    }
    if (response.status == 0) return true;
    if (response.status == GRPC_STATUS_UNKNOWN) return false;
    return grpcStatusToError(response.status);
}

fn lookupPair(net: *const Network, pair: ?SplitSegments.Pair) Error![]PathSegment {
    const p = pair orelse return &.{};
    return pathSegmentsLookup(net, p.src, p.dst);
}

/// Fetches the up, core and down segments from `src` to `dst`: asks the control service whether the destination is a
/// core AS, and then for the segments of each type that the paths need.
pub fn fetchSegments(net: *const Network, src: Ia, dst: Ia) Error!Segments {
    const topology = net.topology;
    const dst_is_core = try dstCoreCheckAt(topology.cs_addr, src, dst);
    const split = try splitSegments(src, topology.local_core, dst, dst_is_core);

    var segments: Segments = .{};
    errdefer segments.deinit();
    segments.ups = try lookupPair(net, split.up);
    segments.cores = try lookupPair(net, split.core);
    segments.downs = try lookupPair(net, split.down);
    return segments;
}

/// Fetches the certificate chains of an AS with a subject key ID from the control service, and returns the first one
/// that the network verifies at a time. `error.CertChainUnverified` if none of them can be verified.
pub fn fetchChain(net: *const Network, ia: Ia, subject_key_id: []const u8, now: i64) Error!CertChain {
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(gpa);
    try proto.encodeChainsRequest(&req, ia.raw(), subject_key_id, now);

    var response = try grpc.unaryCall(net.topology.cs_addr, proto.CHAINS_PATH, req.items);
    defer response.deinit();
    if (response.status != 0) return grpcStatusToError(response.status);

    var r = pb.Reader.init(response.message);
    while (try r.next()) |f| {
        if (f.number != 1) continue;
        const pb_chain = try proto.Chain.decode(try pb.Reader.expectBytes(f));
        var chain = CertChain.parse(pb_chain.as_cert, pb_chain.ca_cert) catch |e| {
            if (e == error.OutOfMemory) return e;
            continue;
        };
        if (network_trcs.verifyRequestedChain(net, &chain, ia, subject_key_id, now)) return chain else |e| {
            chain.deinit();
            if (e == error.OutOfMemory) return e;
        }
    }
    return error.CertChainUnverified;
}

/// Fetches a TRC from the control service. `error.TrcInvalid` if the control service does not have it.
pub fn fetchTrc(net: *const Network, isd: u16, base: u64, serial: u64) Error!Trc {
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(gpa);
    try proto.encodeTrcRequest(&req, isd, base, serial);

    var response = try grpc.unaryCall(net.topology.cs_addr, proto.TRC_PATH, req.items);
    defer response.deinit();
    if (response.status != 0) return grpcStatusToError(response.status);

    // The control service answers with an empty TRC if it does not have the TRC
    const encoded = proto.trcOfResponse(response.message) catch return error.ControlServiceResponseInvalid;
    if (encoded.len == 0) return error.TrcInvalid;
    return Trc.parse(encoded);
}

test {
    _ = @import("control_service_tests.zig");
}
