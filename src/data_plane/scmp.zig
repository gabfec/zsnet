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

//! SCMP messages (csnet: lib/data_plane/scmp.c, include/scion/scion_scmp.h) and how SCMP errors affect paths.

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const Ia = @import("../ia.zig").Ia;
const Path = @import("path.zig").Path;
const PathCollection = @import("../common/path_collection.zig").PathCollection;

/// The type, code and checksum that every SCMP message starts with.
pub const SCMP_HDR_LEN = 4;
pub const SCMP_ECHO_HDR_LEN = SCMP_HDR_LEN + 4;
pub const SCMP_TRACEROUTE_LEN = 24;
/// `SCION_SCMP_ERROR_STRLEN`: the size of a buffer for the text of any SCMP error message.
pub const SCMP_ERROR_STRLEN = 128;

/// The type of an SCMP message; types that the specification does not define are kept as they are.
pub const ScmpType = enum(u8) {
    destination_unreachable = 1,
    packet_too_big = 2,
    parameter_problem = 4,
    external_interface_down = 5,
    internal_connectivity_down = 6,
    echo_request = 128,
    echo_reply = 129,
    traceroute_request = 130,
    traceroute_reply = 131,
    _,

    /// The name of the type, "unknown" if it is not defined.
    pub fn name(self: ScmpType) [:0]const u8 {
        return switch (self) {
            .destination_unreachable => "destination unreachable",
            .packet_too_big => "packet too big",
            .parameter_problem => "parameter problem",
            .external_interface_down => "external interface down",
            .internal_connectivity_down => "internal connectivity down",
            .echo_request => "echo request",
            .echo_reply => "echo reply",
            .traceroute_request => "traceroute request",
            .traceroute_reply => "traceroute reply",
            _ => "unknown",
        };
    }

    /// The description of the code for the type: "none" for code 0 of a type without codes, "unknown" if the
    /// specification does not define the code for the type.
    pub fn codeStr(self: ScmpType, code: u8) [:0]const u8 {
        return switch (self) {
            .destination_unreachable => destinationUnreachableCodeStr(code),
            .parameter_problem => parameterProblemCodeStr(code),
            .packet_too_big,
            .external_interface_down,
            .internal_connectivity_down,
            .echo_request,
            .echo_reply,
            .traceroute_request,
            .traceroute_reply,
            => if (code == 0) "none" else "unknown",
            _ => "unknown",
        };
    }

    pub fn isError(self: ScmpType) bool {
        return @backingInt(self) < 128;
    }
};

fn destinationUnreachableCodeStr(code: u8) [:0]const u8 {
    return switch (code) {
        0 => "no route to destination",
        1 => "communication administratively denied",
        2 => "beyond scope of source address",
        3 => "address unreachable",
        4 => "port unreachable",
        5 => "source address failed ingress/egress policy",
        6 => "reject route to destination",
        else => "unknown",
    };
}

fn parameterProblemCodeStr(code: u8) [:0]const u8 {
    return switch (code) {
        0 => "erroneous header field",
        1 => "unknown next header type",
        16 => "invalid common header",
        17 => "unknown SCION version",
        18 => "flow ID required",
        19 => "invalid packet size",
        20 => "unknown path type",
        21 => "unknown address format",
        32 => "invalid address header",
        33 => "invalid source address",
        34 => "invalid destination address",
        35 => "non-local delivery",
        48 => "invalid path",
        49 => "unknown hop field ingress interface",
        50 => "unknown hop field egress interface",
        51 => "invalid hop field MAC",
        52 => "path expired",
        53 => "invalid segment change",
        64 => "invalid extension header",
        65 => "unknown hop-by-hop option",
        66 => "unknown end-to-end option",
        else => "unknown",
    };
}

/// The type of a serialized SCMP message, 0 if the buffer is too short.
pub fn getType(buf: []const u8) ScmpType {
    return @fromBackingInt(@intCast(if (buf.len > 0) buf[0] else 0));
}

/// The code of a serialized SCMP message, 0 if the buffer is too short.
pub fn getCode(buf: []const u8) u8 {
    return if (buf.len > 1) buf[1] else 0;
}

pub fn isError(buf: []const u8) bool {
    return getType(buf).isError();
}

// ---------------------------------------------------------------------------------------------------------------
// Echo messages

/// An echo request or reply; `data` borrows from the buffer it was deserialized from.
pub const ScmpEcho = struct {
    kind: ScmpType,
    id: u16,
    seqno: u16,
    data: []const u8 = &.{},

    pub fn len(self: ScmpEcho) usize {
        return SCMP_ECHO_HDR_LEN + self.data.len;
    }

    /// `error.BufTooSmall`
    pub fn serialize(self: ScmpEcho, buf: []u8) Error!void {
        if (buf.len < self.len()) return error.BufTooSmall;
        buf[0] = @backingInt(self.kind);
        buf[1] = 0;
        std.mem.writeInt(u16, buf[2..4], 0, .big); // The socket sets the checksum, which covers the SCION header
        std.mem.writeInt(u16, buf[4..6], self.id, .big);
        std.mem.writeInt(u16, buf[6..8], self.seqno, .big);
        @memcpy(buf[SCMP_ECHO_HDR_LEN..self.len()], self.data);
    }

    /// `error.BufTooSmall`, `error.PacketFieldInvalid` for another type, `error.ScmpCodeInvalid` for a code other than 0.
    pub fn deserialize(buf: []const u8) Error!ScmpEcho {
        if (buf.len < SCMP_ECHO_HDR_LEN) return error.BufTooSmall;
        const kind = getType(buf);
        if (kind != .echo_request and kind != .echo_reply) return error.PacketFieldInvalid;
        if (buf[1] != 0) return error.ScmpCodeInvalid;
        return .{
            .kind = kind,
            .id = std.mem.readInt(u16, buf[4..6], .big),
            .seqno = std.mem.readInt(u16, buf[6..8], .big),
            .data = buf[SCMP_ECHO_HDR_LEN..],
        };
    }
};

// ---------------------------------------------------------------------------------------------------------------
// Traceroute messages

pub const ScmpTraceroute = struct {
    kind: ScmpType,
    id: u16,
    seqno: u16,
    /// The IA of the router that answered, 0 in a request.
    ia: Ia,
    /// The interface of the router that answered, 0 in a request.
    interface: u64,

    pub fn serialize(self: ScmpTraceroute, buf: []u8) Error!void {
        if (buf.len < SCMP_TRACEROUTE_LEN) return error.BufTooSmall;
        buf[0] = @backingInt(self.kind);
        buf[1] = 0;
        std.mem.writeInt(u16, buf[2..4], 0, .big); // The socket sets the checksum, which covers the SCION header
        std.mem.writeInt(u16, buf[4..6], self.id, .big);
        std.mem.writeInt(u16, buf[6..8], self.seqno, .big);
        std.mem.writeInt(u64, buf[8..16], self.ia.raw(), .big);
        std.mem.writeInt(u64, buf[16..24], self.interface, .big);
    }

    pub fn deserialize(buf: []const u8) Error!ScmpTraceroute {
        if (buf.len < SCMP_TRACEROUTE_LEN) return error.BufTooSmall;
        const kind = getType(buf);
        if (kind != .traceroute_request and kind != .traceroute_reply) return error.PacketFieldInvalid;
        if (buf[1] != 0) return error.ScmpCodeInvalid;
        return .{
            .kind = kind,
            .id = std.mem.readInt(u16, buf[4..6], .big),
            .seqno = std.mem.readInt(u16, buf[6..8], .big),
            .ia = Ia.fromRaw(std.mem.readInt(u64, buf[8..16], .big)),
            .interface = std.mem.readInt(u64, buf[16..24], .big),
        };
    }
};

// ---------------------------------------------------------------------------------------------------------------
// Error messages

/// The type specific information of an SCMP error.
pub const ScmpErrorInfo = union(enum) {
    none,
    packet_too_big: struct { mtu: u16 },
    parameter_problem: struct { pointer: u16 },
    external_interface_down: struct { ia: Ia, interface: u64 },
    internal_connectivity_down: struct { ia: Ia, ingress_interface: u64, egress_interface: u64 },
};

/// The size of the type specific information that follows the SCMP header, null for a type that is not an error.
fn errorInfoLen(kind: ScmpType) ?usize {
    return switch (kind) {
        .destination_unreachable, .packet_too_big, .parameter_problem => 4,
        // ISD-AS and interface
        .external_interface_down => 16,
        // ISD-AS, ingress interface and egress interface
        .internal_connectivity_down => 24,
        else => null,
    };
}

/// An SCMP error message; `packet` (the quoted packet) borrows from the buffer it was deserialized from. Which
/// variant of `info` is used depends on `kind`: when serializing, information that does not match the type is treated
/// as zero.
pub const ScmpError = struct {
    kind: ScmpType,
    code: u8 = 0,
    info: ScmpErrorInfo = .none,
    packet: []const u8 = &.{},

    /// The size of the serialized message, 0 if the type is not a known error type.
    pub fn len(self: ScmpError) usize {
        const info_len = errorInfoLen(self.kind) orelse return 0;
        return SCMP_HDR_LEN + info_len + self.packet.len;
    }

    /// The checksum is 0: the socket sets it. `error.BufTooSmall`, `error.PacketFieldInvalid` for an unknown type.
    pub fn serialize(self: ScmpError, buf: []u8) Error!void {
        const info_len = errorInfoLen(self.kind) orelse return error.PacketFieldInvalid;
        const total = self.len();
        if (buf.len < total) return error.BufTooSmall;

        buf[0] = @backingInt(self.kind);
        buf[1] = self.code;
        std.mem.writeInt(u16, buf[2..4], 0, .big); // The socket sets the checksum, which covers the SCION header

        const info = buf[SCMP_HDR_LEN .. SCMP_HDR_LEN + info_len];
        @memset(info, 0);
        switch (self.kind) {
            .packet_too_big => if (self.info == .packet_too_big) {
                std.mem.writeInt(u16, info[2..4], self.info.packet_too_big.mtu, .big);
            },
            .parameter_problem => if (self.info == .parameter_problem) {
                std.mem.writeInt(u16, info[2..4], self.info.parameter_problem.pointer, .big);
            },
            .external_interface_down => if (self.info == .external_interface_down) {
                const i = self.info.external_interface_down;
                std.mem.writeInt(u64, info[0..8], i.ia.raw(), .big);
                std.mem.writeInt(u64, info[8..16], i.interface, .big);
            },
            .internal_connectivity_down => if (self.info == .internal_connectivity_down) {
                const i = self.info.internal_connectivity_down;
                std.mem.writeInt(u64, info[0..8], i.ia.raw(), .big);
                std.mem.writeInt(u64, info[8..16], i.ingress_interface, .big);
                std.mem.writeInt(u64, info[16..24], i.egress_interface, .big);
            },
            else => {},
        }

        @memcpy(buf[SCMP_HDR_LEN + info_len .. total], self.packet);
    }

    /// The code and the checksum are not validated. `error.PacketFieldInvalid` if the type is not an error type.
    pub fn deserialize(buf: []const u8) Error!ScmpError {
        if (buf.len < SCMP_HDR_LEN) return error.BufTooSmall;
        const kind = getType(buf);
        const info_len = errorInfoLen(kind) orelse return error.PacketFieldInvalid;
        const header_len = SCMP_HDR_LEN + info_len;
        if (buf.len < header_len) return error.BufTooSmall;
        if (buf.len - header_len > std.math.maxInt(u16)) return error.MsgTooLarge;

        const info = buf[SCMP_HDR_LEN..header_len];
        const parsed: ScmpErrorInfo = switch (kind) {
            .packet_too_big => .{ .packet_too_big = .{ .mtu = std.mem.readInt(u16, info[2..4], .big) } },
            .parameter_problem => .{ .parameter_problem = .{ .pointer = std.mem.readInt(u16, info[2..4], .big) } },
            .external_interface_down => .{ .external_interface_down = .{
                .ia = Ia.fromRaw(std.mem.readInt(u64, info[0..8], .big)),
                .interface = std.mem.readInt(u64, info[8..16], .big),
            } },
            .internal_connectivity_down => .{ .internal_connectivity_down = .{
                .ia = Ia.fromRaw(std.mem.readInt(u64, info[0..8], .big)),
                .ingress_interface = std.mem.readInt(u64, info[8..16], .big),
                .egress_interface = std.mem.readInt(u64, info[16..24], .big),
            } },
            else => .none,
        };
        return .{ .kind = kind, .code = buf[1], .info = parsed, .packet = buf[header_len..] };
    }

    /// The text of `scion_scmp_error_str`, for example "SCMP error: destination unreachable (port unreachable)".
    pub fn write(self: ScmpError, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("SCMP error: {s}", .{self.kind.name()});
        const code = self.kind.codeStr(self.code);
        if (!std.mem.eql(u8, code, "none")) try w.print(" ({s})", .{code});
        switch (self.info) {
            .packet_too_big => |i| try w.print(", MTU {d}", .{i.mtu}),
            .parameter_problem => |i| try w.print(", pointer {d}", .{i.pointer}),
            .external_interface_down => |i| try w.print(", {f} interface {d}", .{ i.ia, i.interface }),
            .internal_connectivity_down => |i| try w.print(", {f} interfaces {d}>{d}", .{ i.ia, i.ingress_interface, i.egress_interface }),
            // The other types carry no further information.
            .none => {},
        }
    }
};

/// Called for the SCMP errors that a socket receives. For C handlers (`struct scion_scmp_error_handler`)
/// `capi/scmp.zig` makes one whose `func` converts the error to the C struct and calls the C function.
pub const ScmpErrorHandler = struct {
    ctx: ?*anyopaque = null,
    func: *const fn (ctx: ?*anyopaque, err: *const ScmpError) void,
};

// ---------------------------------------------------------------------------------------------------------------
// Paths that are affected by errors

/// Whether the error says that the path is broken (the interface or the AS that the error names is on the path).
/// An external interface error affects the paths that use the interface. An internal connectivity error affects the
/// paths that pass through the AS between the two interfaces.
pub fn pathIsAffected(path: *const Path, err: *const ScmpError) bool {
    const meta = path.metadata orelse return false;
    const ifs = meta.interfaces;
    switch (err.info) {
        .external_interface_down => |e| {
            if (err.kind != .external_interface_down) return false;
            for (ifs) |i| {
                if (i.ia == e.ia and i.id == e.interface) return true;
            }
            return false;
        },
        .internal_connectivity_down => |e| {
            if (err.kind != .internal_connectivity_down) return false;
            if (ifs.len < 2) return false;
            for (ifs[0 .. ifs.len - 1], ifs[1..]) |a, b| {
                // The path enters the AS on one of the interfaces and leaves it on the other one.
                if (a.ia == e.ia and b.ia == e.ia and
                    ((a.id == e.ingress_interface and b.id == e.egress_interface) or
                        (a.id == e.egress_interface and b.id == e.ingress_interface))) return true;
            }
            return false;
        },
        else => return false,
    }
}

/// Marks the paths of the collection that the error affects as down: `down_since` is `sys.monotonicNs() + 1`, only
/// if the path is not already down (a path that is down keeps the time of its first mark).
pub fn markDown(paths: *PathCollection, err: *const ScmpError) void {
    const now = sys.monotonicNs() + 1;
    for (paths.items()) |path| {
        if (path.down_since == 0 and pathIsAffected(path, err)) path.down_since = now;
    }
}

test {
    _ = @import("scmp_tests.zig");
}
