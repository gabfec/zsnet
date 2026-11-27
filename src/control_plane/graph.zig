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

//! Combines path segments to paths (csnet: lib/control_plane/graph.c): the directed multigraph of the segments
//! (DMG) and the search for the paths in it, including shortcuts and peering links.

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const Ia = @import("../ia.zig").Ia;
const Topology = @import("topology.zig").Topology;
const PathSegment = @import("../common/path_segment.zig").PathSegment;
const AsEntry = @import("../common/as_entry.zig").AsEntry;
const HopField = @import("../common/hop_field.zig").HopField;
const InfoField = @import("../common/info_field.zig").InfoField;
const path_mod = @import("../data_plane/path.zig");
const Path = path_mod.Path;
const PathHeader = path_mod.PathHeader;
const path_metadata = @import("path_metadata.zig");
const PathMetadata = path_metadata.PathMetadata;
const PathInterface = path_metadata.PathInterface;

const gpa = sys.allocator;

// The segments are put into a directed multigraph whose vertices are ASes (or peering links) and whose edges are the
// ways a segment can be traversed. All paths from the source to the destination are then extracted and converted to
// SCION paths. This is a port of the algorithm of the Go implementation
// (https://github.com/scionproto/scion/blob/master/private/path/combinator/graph.go) the way csnet implements it, so
// that the resulting paths come in the same order.

const SegmentType = enum { up, core, down };

const InputSegment = struct {
    segment: *const PathSegment,
    kind: SegmentType,
};

const Vertex = struct {
    ia: Ia,
    // For peering:
    up_ia: Ia = Ia.fromRaw(0),
    up_ifid: u16 = 0,
    down_ia: Ia = Ia.fromRaw(0),
    down_ifid: u16 = 0,

    fn fromIa(ia: Ia) Vertex {
        return .{ .ia = ia };
    }

    fn fromPeer(up_ia: Ia, up_ifid: u16, down_ia: Ia, down_ifid: u16) Vertex {
        return .{ .ia = Ia.fromRaw(0), .up_ia = up_ia, .up_ifid = up_ifid, .down_ia = down_ia, .down_ifid = down_ifid };
    }

    fn reverse(self: *Vertex) void {
        std.mem.swap(Ia, &self.up_ia, &self.down_ia);
        std.mem.swap(u16, &self.up_ifid, &self.down_ifid);
    }

    fn eql(a: Vertex, b: Vertex) bool {
        return a.ia == b.ia and a.up_ia == b.up_ia and a.up_ifid == b.up_ifid and a.down_ia == b.down_ia and
            a.down_ifid == b.down_ifid;
    }
};

const Edge = struct {
    weight: usize,
    shortcut: usize,
    peer: u16,
};

const SolutionEdge = struct {
    edge: Edge,
    segment: usize,
};

/// A path through the graph. Owns `edges`.
const PathSolution = struct {
    edges: []SolutionEdge,
    current_vertex: Vertex,
    current_seg: ?usize,
    cost: usize,
};

/// The directed multigraph. All the levels keep the order of insertion, which determines the order the paths are
/// found in: source vertex -> destination vertex -> input segment -> edge.
const Dmg = struct {
    const SegEdge = struct { segment: usize, edge: Edge };
    const Dst = struct { vertex: Vertex, edges: std.ArrayList(SegEdge) = .empty };
    const Node = struct { vertex: Vertex, dsts: std.ArrayList(Dst) = .empty };

    nodes: std.ArrayList(Node) = .empty,

    fn deinit(self: *Dmg) void {
        for (self.nodes.items) |*n| {
            for (n.dsts.items) |*d| d.edges.deinit(gpa);
            n.dsts.deinit(gpa);
        }
        self.nodes.deinit(gpa);
    }

    fn addEdge(self: *Dmg, src: Vertex, dst: Vertex, segment: usize, edge: Edge) Error!void {
        const src_node = self.findNode(src) orelse blk: {
            try self.nodes.append(gpa, .{ .vertex = src });
            break :blk &self.nodes.items[self.nodes.items.len - 1];
        };
        var dst_entry: ?*Dst = null;
        for (src_node.dsts.items) |*d| {
            if (d.vertex.eql(dst)) {
                dst_entry = d;
                break;
            }
        }
        if (dst_entry == null) {
            try src_node.dsts.append(gpa, .{ .vertex = dst });
            dst_entry = &src_node.dsts.items[src_node.dsts.items.len - 1];
        }
        const edges = &dst_entry.?.edges;
        for (edges.items) |*e| {
            if (e.segment == segment) {
                e.edge = edge;
                return;
            }
        }
        try edges.append(gpa, .{ .segment = segment, .edge = edge });
    }

    fn findNode(self: *const Dmg, vertex: Vertex) ?*Node {
        for (self.nodes.items) |*n| if (n.vertex.eql(vertex)) return n;
        return null;
    }
};

// dmg Construction

fn traverseSegment(graph: *Dmg, index: usize, input: InputSegment) Error!void {
    const as_entries = input.segment.as_entries;
    const len = as_entries.len;

    if (len == 0) return error.Generic;

    if (input.kind == .core) {
        const src = Vertex.fromIa(as_entries[len - 1].local);
        const dst = Vertex.fromIa(as_entries[0].local);
        return graph.addEdge(src, dst, index, .{ .weight = len - 1, .shortcut = 0, .peer = 0 });
    }

    const Tuple = struct { src: Vertex, dst: Vertex, peer: u16 };

    const pinned_ia = as_entries[len - 1].local;
    var i: usize = len;
    while (i >= 1) : (i -= 1) {
        const current = &as_entries[i - 1];
        const current_ia = current.local;

        // At most one tuple for the AS itself, and one for every peer entry
        if (i != len) {
            try addTuple(graph, index, input, i, len, Tuple{ .src = Vertex.fromIa(pinned_ia), .dst = Vertex.fromIa(current_ia), .peer = 0 });
        }
        for (current.peer_entries, 0..) |peer_entry, j| {
            const ingress = peer_entry.hop_field.cons_ingress;
            const remote = peer_entry.peer_interface;
            try addTuple(graph, index, input, i, len, Tuple{
                .src = Vertex.fromIa(pinned_ia),
                .dst = Vertex.fromPeer(current_ia, ingress, peer_entry.peer, remote),
                .peer = @intCast(j + 1),
            });
        }
    }
}

fn addTuple(graph: *Dmg, index: usize, input: InputSegment, i: usize, len: usize, tuple: anytype) Error!void {
    var t = tuple;
    var weight = len - i;

    if (input.kind == .down) {
        t.dst.reverse();
        std.mem.swap(Vertex, &t.src, &t.dst);
        if (t.peer != 0) weight += 1;
    }
    try graph.addEdge(t.src, t.dst, index, .{ .weight = weight, .shortcut = i - 1, .peer = t.peer });
}

/// The segments in the order up, core, down (so the index of a segment in `inputs` is its position in this order).
fn newDmg(
    graph: *Dmg,
    inputs: *std.ArrayList(InputSegment),
    ups: []const PathSegment,
    cores: []const PathSegment,
    downs: []const PathSegment,
) Error!void {
    const lists = [_][]const PathSegment{ ups, cores, downs };
    const kinds = [_]SegmentType{ .up, .core, .down };
    for (lists, kinds) |list, kind| {
        for (list) |*segment| {
            try inputs.append(gpa, .{ .segment = segment, .kind = kind });
            const index = inputs.items.len - 1;
            try traverseSegment(graph, index, inputs.items[index]);
        }
    }
}

// Path Extraction

fn validNextSeg(current: ?InputSegment, next: InputSegment) bool {
    // If we have no current segment, any segment can be first.
    const cur = current orelse return true;
    return switch (cur.kind) {
        .up => next.kind == .core or next.kind == .down,
        .core => next.kind == .down,
        .down => false,
    };
}

/// Determines if the path solution a is 'less' than b. This is determined in order: number of hops, number of
/// segments, segment IDs, shortcut index and peer entry index.
fn pathSolLess(a: PathSolution, b: PathSolution, inputs: []const InputSegment) bool {
    // number of hops
    if (a.cost != b.cost) return a.cost < b.cost;

    // number of segments
    if (a.edges.len != b.edges.len) return a.edges.len < b.edges.len;

    for (a.edges, b.edges) |edge_a, edge_b| {
        // segment IDs
        const id_a = inputs[edge_a.segment].segment.info.segment_id;
        const id_b = inputs[edge_b.segment].segment.info.segment_id;
        if (id_a != id_b) return id_a < id_b;

        // shortcut index
        if (edge_a.edge.shortcut != edge_b.edge.shortcut) return edge_a.edge.shortcut < edge_b.edge.shortcut;

        // peer entry index
        if (edge_a.edge.peer != edge_b.edge.peer) return edge_a.edge.peer < edge_b.edge.peer;
    }
    return false;
}

/// The selection sort of csnet. It is not stable, which matters for solutions that compare equal.
fn sortPathSolutions(paths: []PathSolution, inputs: []const InputSegment) void {
    for (0..paths.len) |pos| {
        var candidate = pos;
        for (pos + 1..paths.len) |test_pos| {
            if (pathSolLess(paths[test_pos], paths[candidate], inputs)) candidate = test_pos;
        }
        if (candidate != pos) std.mem.swap(PathSolution, &paths[candidate], &paths[pos]);
    }
}

fn freeSolutions(solutions: []PathSolution) void {
    for (solutions) |s| gpa.free(s.edges);
}

/// Extracts all available paths from a source IA to a destination IA in a given dmg. The solutions own their edges.
fn getPathsFromGraph(
    dmg: *const Dmg,
    inputs: []const InputSegment,
    src_ia: Ia,
    dst_ia: Ia,
    paths: *std.ArrayList(PathSolution),
) Error!void {
    const src = Vertex.fromIa(src_ia);
    if (dmg.findNode(src) == null) return error.NoPaths;
    const dst = Vertex.fromIa(dst_ia);

    // A queue with a head index: the solutions that still have to be extended
    var queue: std.ArrayList(PathSolution) = .empty;
    defer {
        freeSolutions(queue.items);
        queue.deinit(gpa);
    }
    try queue.append(gpa, .{ .edges = &.{}, .current_vertex = src, .current_seg = null, .cost = 0 });
    var head: usize = 0;

    while (head < queue.items.len) {
        const current = queue.items[head];
        head += 1;
        // The popped solution is not needed after this iteration
        defer {
            gpa.free(current.edges);
            queue.items[head - 1].edges = &.{};
        }
        const node = dmg.findNode(current.current_vertex) orelse continue;

        for (node.dsts.items) |dst_entry| {
            for (dst_entry.edges.items) |seg_edge| {
                const current_seg: ?InputSegment = if (current.current_seg) |s| inputs[s] else null;
                if (!validNextSeg(current_seg, inputs[seg_edge.segment])) continue;

                const new_edges = try gpa.alloc(SolutionEdge, current.edges.len + 1);
                @memcpy(new_edges[0..current.edges.len], current.edges);
                new_edges[current.edges.len] = .{ .edge = seg_edge.edge, .segment = seg_edge.segment };
                const solution: PathSolution = .{
                    .edges = new_edges,
                    .current_vertex = dst_entry.vertex,
                    .current_seg = seg_edge.segment,
                    .cost = current.cost + seg_edge.edge.weight,
                };

                const target = if (dst.eql(dst_entry.vertex)) paths else &queue;
                target.append(gpa, solution) catch |err| {
                    gpa.free(new_edges);
                    return err;
                };
            }
        }
    }

    sortPathSolutions(paths.items, inputs);
}

// Convert path solution to path

/// Implementation of https://github.com/scionproto/scion/blob/master/private/path/combinator/graph.go#L500
/// Comments also mostly taken from the Go implementation.
fn calculateBeta(sol_edge: SolutionEdge, inputs: []const InputSegment) u16 {
    // If this is a peer hop, we need to set beta[i] = beta[i+1]. That is, the SegID
    // accumulator must correspond to the next (in construction order) hop.
    //
    // This is because this peering hop has a MAC that chains to its non-peering
    // counterpart, the same as what the next hop (in construction order) chains to.
    // So both this and the next hop are to be validated from the same SegID
    // accumulator value: the one for the *next* hop, calculated on the regular
    // non-peering segment.
    //
    // Note that, when traversing peer hops, the SegID accumulator is left untouched for the
    // next router on the path to use.
    const input = inputs[sol_edge.segment];
    const peer: usize = @intFromBool(sol_edge.edge.peer != 0);
    const index: usize = if (input.kind == .down)
        sol_edge.edge.shortcut + peer
    else blk: {
        // Last entry is not used.
        const last = input.segment.as_entries.len - 1;
        break :blk if (last == sol_edge.edge.shortcut and sol_edge.edge.peer != 0) last + 1 else last;
    };
    var beta = input.segment.info.segment_id;
    for (input.segment.as_entries[0..index]) |entry| {
        const mac = entry.hop_entry.hop_field.mac;
        beta ^= std.mem.readInt(u16, mac[0..2], .big);
    }
    return beta;
}

/// The most hop fields of a segment (the length fields of the meta header have 6 bits) and of a whole path.
const max_segment_hops = 63;
const max_path_hops = path_mod.MAX_HOPS;

/// The buffers of the conversion of a solution, heap allocated once so that the stack of the callers stays small
/// (the path of the ESP32 has a stack of a few KB).
const Scratch = struct {
    /// The hop fields, interfaces and AS entries of the segment that is converted, in the order they are collected.
    hops: [max_segment_hops]HopField,
    interfaces: [2 * max_segment_hops]PathInterface,
    entries: [max_segment_hops]*const AsEntry,
    /// The interfaces and AS entries of the whole path.
    all_interfaces: [2 * max_path_hops]PathInterface,
    all_entries: [max_path_hops]*const AsEntry,
    header: PathHeader,
};

/// Converts a path solution into a path. Implementation of
/// https://github.com/scionproto/scion/blob/master/private/path/combinator/graph.go#L313
fn pathSolutionToPath(solution: PathSolution, inputs: []const InputSegment, topology: *const Topology, scratch: *Scratch) Error!Path {
    // A SCION path has at most three segments and 64 hop fields
    if (solution.edges.len > path_mod.MAX_INFS) return error.Generic;

    var mtu: u16 = std.math.maxInt(u16);
    var expiry: i64 = std.math.maxInt(i64);
    var num_hops: usize = 0;
    var num_interfaces: usize = 0;
    var num_entries: usize = 0;
    const header = &scratch.header;
    header.* = .{};

    for (solution.edges) |sol_edge| {
        const input = inputs[sol_edge.segment];
        const as_entries = input.segment.as_entries;
        const shortcut = sol_edge.edge.shortcut;

        const count = as_entries.len - shortcut;
        if (count > max_segment_hops or num_hops + count > max_path_hops) return error.Generic;

        var hops_len: usize = 0;
        var interfaces_len: usize = 0;
        var entries_len: usize = 0;
        var min_exp_time: u8 = std.math.maxInt(u8);

        // Segments are in construction order, regardless of whether they're up or down segments. We traverse them
        // FROM THE END. So, in reverse forwarding order for down segments and in forwarding order for up segments.
        // We go through each AS entry, starting from the last one until we find a shortcut (which can be 0, meaning
        // the end of the segment).
        var i: usize = as_entries.len;
        while (i > shortcut) : (i -= 1) {
            const is_shortcut = i - 1 == shortcut and shortcut != 0;
            const is_peer = i - 1 == shortcut and sol_edge.edge.peer != 0;
            const as_entry = &as_entries[i - 1];
            scratch.entries[entries_len] = as_entry;
            entries_len += 1;

            var source_hop: HopField = undefined;
            var link_mtu: u16 = undefined;
            if (!is_peer) {
                source_hop = as_entry.hop_entry.hop_field;
                link_mtu = as_entry.hop_entry.ingress_mtu;
            } else {
                const peer_index: usize = sol_edge.edge.peer - 1;
                if (peer_index >= as_entry.peer_entries.len) return error.Generic;
                const peer = as_entry.peer_entries[peer_index];
                source_hop = peer.hop_field;
                link_mtu = peer.peer_mtu;
            }
            const hop_field: HopField = .{
                .ingress_router_alert = false,
                .egress_router_alert = false,
                .exp_time = source_hop.exp_time,
                .cons_ingress = source_hop.cons_ingress,
                .cons_egress = source_hop.cons_egress,
                .mac = source_hop.mac,
            };

            // We directly keep a global list and not a list per segment.
            if (hop_field.cons_egress != 0) {
                scratch.interfaces[interfaces_len] = .{ .id = hop_field.cons_egress, .ia = as_entry.local };
                interfaces_len += 1;
            }
            if (hop_field.cons_ingress != 0 and (!is_shortcut or is_peer)) {
                scratch.interfaces[interfaces_len] = .{ .id = hop_field.cons_ingress, .ia = as_entry.local };
                interfaces_len += 1;
            }

            scratch.hops[hops_len] = hop_field;
            hops_len += 1;

            mtu = @min(mtu, as_entry.mtu);
            if (link_mtu != 0 and link_mtu < mtu) mtu = link_mtu;
            min_exp_time = @min(min_exp_time, hop_field.exp_time);
        }

        // Put the hops in forwarding order. Needed for down segments since we collected hops from the end, just like
        // for up segments.
        if (input.kind == .down) {
            std.mem.reverse(HopField, scratch.hops[0..hops_len]);
            std.mem.reverse(PathInterface, scratch.interfaces[0..interfaces_len]);
            std.mem.reverse(*const AsEntry, scratch.entries[0..entries_len]);
        }

        // Note: The current Go implementation inconsistently uses both uint32 and int64 for the timestamp. According
        // to the proto definition the timestamp can be a 64-bit signed integer. However, in the SCION dataplane
        // specification of the Path Info Field the timestamp can only be represented with 32 bits on the wire. Hence,
        // we downcast the timestamp to a 32-bit unsigned integer here.
        const info: InfoField = .{
            .peer = sol_edge.edge.peer != 0,
            .cons_dir = input.kind == .down,
            .seg_id = calculateBeta(sol_edge, inputs),
            .timestamp = @truncate(@as(u64, @bitCast(input.segment.info.timestamp))),
        };

        const seg_index = header.num_infos;
        header.meta.seg_len[seg_index] = @intCast(hops_len);
        header.info_buf[seg_index] = info;
        header.num_infos += 1;
        @memcpy(header.hop_buf[num_hops..][0..hops_len], scratch.hops[0..hops_len]);
        num_hops += hops_len;
        @memcpy(scratch.all_interfaces[num_interfaces..][0..interfaces_len], scratch.interfaces[0..interfaces_len]);
        num_interfaces += interfaces_len;
        @memcpy(scratch.all_entries[num_entries..][0..entries_len], scratch.entries[0..entries_len]);
        num_entries += entries_len;

        // Expiry calculation defined in https://docs.scion.org/en/latest/protocols/scion-header.html#hop-field
        const curr_expiry = @as(i64, info.timestamp) + @divTrunc((1 + @as(i64, min_exp_time)) * (24 * 60 * 60), 256);
        expiry = @min(expiry, curr_expiry);
    }
    header.num_hops = num_hops;

    // Set First Hop IFID
    if (num_interfaces == 0) return error.NoPaths;
    const underlay = try topology.nextUnderlayHop(scratch.all_interfaces[0].id);

    var metadata = try PathMetadata.collect(
        scratch.all_interfaces[0..num_interfaces],
        scratch.all_entries[0..num_entries],
        mtu,
        expiry,
    );
    errdefer metadata.deinit();

    // Create raw path
    const raw = try gpa.alloc(u8, header.serializedLen());
    errdefer gpa.free(raw);
    header.serializeInto(raw);

    var path = Path.init(Ia.fromRaw(0), Ia.fromRaw(0), .scion, raw);
    path.underlay_next_hop = underlay;
    path.metadata = metadata;
    path.weight = @intCast(solution.cost);
    return path;
}

fn containsLoop(path: *const Path) bool {
    const meta = path.metadata orelse return false;
    if (meta.interfaces.len < 2) return false;

    for (1..meta.interfaces.len) |outer| {
        const current = meta.interfaces[outer];
        var duplicate_seen = false;
        for (meta.interfaces[0..outer]) |tested| {
            if (tested.ia == current.ia) {
                if (duplicate_seen) return true;
                duplicate_seen = true;
            }
        }
    }
    return false;
}

/// Whether two paths have the same list of interface ids (they are compared by it).
fn sameInterfaceIds(a: *const Path, b: *const Path) bool {
    const ia: []const PathInterface = if (a.metadata) |m| m.interfaces else &.{};
    const ib: []const PathInterface = if (b.metadata) |m| m.interfaces else &.{};
    if (ia.len != ib.len) return false;
    for (ia, ib) |x, y| if (x.id != y.id) return false;
    return true;
}

fn solutionsToPaths(
    solutions: []const PathSolution,
    inputs: []const InputSegment,
    src: Ia,
    dst: Ia,
    topology: *const Topology,
) Error![]Path {
    const scratch = try gpa.create(Scratch);
    defer gpa.destroy(scratch);

    var paths: std.ArrayList(Path) = .empty;
    errdefer {
        for (paths.items) |*p| p.deinit();
        paths.deinit(gpa);
    }

    for (solutions) |solution| {
        // pathSolutionToPath might fail, in that case the current path is likely garbage. We just ignore it, some
        // other conversions might have worked, giving as still a list of usable paths. Running out of memory is not
        // ignored.
        var path = pathSolutionToPath(solution, inputs, topology, scratch) catch |err| {
            if (err == error.OutOfMemory) return err;
            continue;
        };
        path.src = src;
        path.dst = dst;

        // To compare paths, we use the list of ifids.
        var duplicate = containsLoop(&path);
        if (!duplicate) {
            for (paths.items) |*other| {
                if (sameInterfaceIds(other, &path)) {
                    duplicate = true;
                    break;
                }
            }
        }
        if (duplicate) {
            path.deinit();
            continue;
        }
        paths.append(gpa, path) catch |err| {
            path.deinit();
            return err;
        };
    }

    if (paths.items.len == 0) return error.NoPaths;
    return paths.toOwnedSlice(gpa);
}

/// Builds all paths from `src` to `dst` from the segments (`opt` is the option flags of `fetch`, for the debug
/// output). The result is a slice allocated with `sys.allocator` whose paths own their raw header and their metadata
/// (hand it to `PathCollection.fromPaths`); `error.NoPaths` if there is none. The paths have their metadata
/// (`PathMetadata.collect`), their underlay next hop (`Topology.nextUnderlayHop`) and their weight set.
///
/// A segment that does not fit into a SCION path header (more than 63 hop fields in a segment, more than 64 in a
/// path) cannot be part of a path: the paths through it are skipped, like the ones that fail to convert for another
/// reason.
pub fn buildPaths(
    src: Ia,
    dst: Ia,
    topology: *const Topology,
    ups: []const PathSegment,
    cores: []const PathSegment,
    downs: []const PathSegment,
    opt: u32,
) Error![]Path {
    _ = opt; // csnet has no debug output here either

    var dmg: Dmg = .{};
    defer dmg.deinit();
    var inputs: std.ArrayList(InputSegment) = .empty;
    defer inputs.deinit(gpa);
    try newDmg(&dmg, &inputs, ups, cores, downs);

    var solutions: std.ArrayList(PathSolution) = .empty;
    defer {
        freeSolutions(solutions.items);
        solutions.deinit(gpa);
    }
    getPathsFromGraph(&dmg, inputs.items, src, dst, &solutions) catch |err| return err;

    return solutionsToPaths(solutions.items, inputs.items, src, dst, topology);
}

test {
    _ = @import("graph_tests.zig");
}
