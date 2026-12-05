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

//! zsnet: SCION networking in Zig, the Zig implementation of csnet. This file is the root of the module `zsnet` (the
//! Zig API, below) and of the static library `libscion.a` (the C API of csnet, `include/scion/`): with the build option
//! `capi` it pulls in the modules that export the C symbols (`src/capi/*.zig`).
//!
//! The Zig API, see `examples/*.zig`:
//!
//!     const topology = try zsnet.Topology.fromFile("topology.json");
//!     defer topology.release();
//!     var network = zsnet.Network.init(topology);
//!     defer network.deinit();
//!     const socket = try zsnet.Socket.open(.inet, .udp, &network);
//!     defer socket.destroy();
//!     try socket.connect(.{ .ip = zsnet.Ip.parse("10.0.0.1").?, .port = 31000 }, try zsnet.Ia.parse("1-ff00:0:110"));
//!     _ = try socket.send("hello");
//!
//! Memory is allocated with the allocator of the C library (`malloc`), the library is single threaded. See DESIGN.md
//! for the module map and the contracts between the modules.

const std = @import("std");
const builtin = @import("builtin");
const config = @import("config");
const sys = @import("sys.zig");
const errors = @import("error.zig");
const addr = @import("addr.zig");
const path_fetch = @import("control_plane/path_fetch.zig");
const path_metadata = @import("control_plane/path_metadata.zig");
const policy_mod = @import("control_plane/policy.zig");
const path_collection = @import("common/path_collection.zig");
const socket_mod = @import("data_plane/socket.zig");
const selector_mod = @import("data_plane/selector.zig");
const scmp_mod = @import("data_plane/scmp.zig");
const timestamp_mod = @import("data_plane/timestamp.zig");

/// Release builds of the library drop the panic messages (and with them the formatting code and the stack trace
/// machinery of std.debug), which is what a small library for C programs and microcontrollers wants.
pub const panic = if (builtin.mode == .debug) std.debug.FullPanic(std.debug.defaultPanic) else std.debug.no_panic;

// The modules with `export fn` and `export var`: referencing them is what puts the symbols into the library.
comptime {
    if (config.capi) {
        _ = @import("capi/util.zig");
        _ = @import("capi/topology.zig");
        _ = @import("capi/network.zig");
        _ = @import("capi/path.zig");
        _ = @import("capi/policy.zig");
        _ = @import("capi/selector.zig");
        _ = @import("capi/scmp.zig");
        _ = @import("capi/socket.zig");
        _ = @import("capi/timestamp.zig");
        // The ESP32 has no DNS and no HTTP client: no bootstrapper (like csnet)
        if (!config.espidf) _ = @import("capi/bootstrap.zig");
        // The QUIC library (-Dquic), the C API of `quic/connection.zig`
        if (config.quic) _ = @import("quic/root.zig");
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The Zig API

/// The errors of the library. Each has a code of the C API (`errorCode`) and a message (`errorMessage`).
pub const Error = errors.Error;
/// The code of an error in the C API (`SCION_ERR_*`, negative), for example -3 for `error.NoPaths`.
pub const errorCode = errors.code;
/// The message of an error (`scion_strerror`), for example "no paths".
pub const errorMessage = errors.message;

/// An ISD-AS number: `Ia.parse("1-ff00:0:110")`, formatted with `{f}`.
pub const Ia = @import("ia.zig").Ia;
/// An IP address: `Ip.parse("10.0.0.1")`.
pub const Ip = addr.Ip;
/// A host address with a port.
pub const SocketAddr = addr.SocketAddr;
/// `.inet` or `.inet6`.
pub const AddrFamily = addr.AddrFamily;

/// The topology of the local AS, reference counted: `Topology.fromFile` (a `topology.json`, with the control service)
/// or `Topology.fromEndhostApi` (the endhost API at a URL), then `release`.
pub const Topology = @import("control_plane/topology.zig").Topology;
/// The local SCION network of a topology: `Network.init(topology)`, then `deinit`.
pub const Network = @import("control_plane/network.zig").Network;
/// Bootstraps the topology of the local AS (DNS discovery and the bootstrap server) and writes it to the file. Not on
/// the ESP32, which has no DNS (`void` there).
pub const bootstrap = if (config.espidf) {} else @import("control_plane/bootstrapper.zig").bootstrap;

/// A SCION socket: `Socket.open(.inet, .udp, &network)`, then `destroy`.
pub const Socket = socket_mod.Socket;
/// `.udp` or `.scmp`.
pub const Proto = socket_mod.Proto;
/// A received message: its length and its sender.
pub const RecvMsg = socket_mod.RecvMsg;
/// Where `Socket.sendMsg` sends to.
pub const Dest = socket_mod.Dest;
/// A buffer of a message that is received (`Socket.recvMsg`): base and length.
pub const iovec = sys.iovec;
/// A buffer of a message that is sent (`Socket.sendMsgV`): base and length.
pub const iovec_const = sys.iovec_const;
/// The option of the debug mode of a socket (`Socket.setDebug`), at the level SOL_SOCKET.
pub const SO_DEBUG = socket_mod.SCION_SO_DEBUG;

/// A path through the SCION network, formatted with `{f}` like `scion_path_print`.
pub const Path = @import("data_plane/path.zig").Path;
/// The paths to a destination, formatted with `{f}` like `scion_path_collection_print`.
pub const PathCollection = path_collection.PathCollection;
/// A function that decides about a path, with a context.
pub const PathPredicate = path_collection.Predicate;
/// A function that compares two paths, with a context.
pub const PathComparator = path_collection.Comparator;
/// What is known about a path: its interfaces, MTU, latencies, bandwidths, ...
pub const PathMetadata = path_metadata.PathMetadata;
pub const PathInterface = path_metadata.PathInterface;

pub const FetchOptions = struct {
    /// Print what the lookup does.
    debug: bool = false,
};

/// Fetches the paths from the local AS to `dst` from the control plane of the network (`scion_path_collection_fetch`).
/// The caller owns the collection (`deinit`).
pub fn fetchPaths(network: *const Network, dst: Ia, options: FetchOptions) Error!PathCollection {
    return path_fetch.fetch(network, dst, if (options.debug) path_fetch.FETCH_OPT_DEBUG else 0);
}

/// A path policy: which paths a socket may use, and in which order (`Socket.setPolicy`).
pub const PathPolicy = policy_mod.PathPolicy;
/// The path policies of the library.
pub const policy = struct {
    pub const least_hops = policy_mod.least_hops;
    pub const highest_mtu = policy_mod.highest_mtu;
    pub const lowest_latency = policy_mod.lowest_latency;
    pub const highest_bandwidth = policy_mod.highest_bandwidth;
    pub const minMtu = policy_mod.minMtu;
};

/// A path selector: which of the allowed paths a connected socket uses for a packet (`Socket.setSelector`).
pub const PathSelector = selector_mod.PathSelector;
/// The selector of the sockets: the current path while it is not down.
pub const default_selector = selector_mod.default_selector;

/// SCMP messages: the errors a socket receives (`Socket.setScmpErrorHandler`), echo and traceroute.
pub const ScmpType = scmp_mod.ScmpType;
pub const ScmpError = scmp_mod.ScmpError;
pub const ScmpErrorInfo = scmp_mod.ScmpErrorInfo;
pub const ScmpErrorHandler = scmp_mod.ScmpErrorHandler;
pub const ScmpEcho = scmp_mod.ScmpEcho;
pub const ScmpTraceroute = scmp_mod.ScmpTraceroute;

/// The timestamps of sent and received packets (of the kernel or of the hardware on Linux).
pub const timestamp = struct {
    pub const Level = timestamp_mod.TimestampLevel;
    pub const Timestamp = timestamp_mod.Timestamp;
    pub const RxControlBuffer = timestamp_mod.RxControlBuffer;
    pub const setLevel = timestamp_mod.setLevel;
    pub const getRx = timestamp_mod.getRx;
    pub const getTx = timestamp_mod.getTx;
    pub const setHwTimestamping = timestamp_mod.setHwtimestamping;
};

/// The QUIC client (`quic.Connection.connect`).
pub const quic = struct {
    pub const Connection = @import("quic/connection.zig").Connection;
    pub const Options = @import("quic/connection.zig").Options;
};

/// The monotonic clock of the library (`CLOCK_MONOTONIC`) in milliseconds. It also works on the ESP32, where `std.Io`
/// has no clock.
pub const monotonicMs = sys.monotonicMs;

/// Prints to the standard output with the stdio of the C library, which the library prints its own output with (the
/// debug output of the sockets and of the path lookup), so that the output stays in order.
pub fn print(comptime fmt: []const u8, args: anytype) void {
    var aw: std.Io.Writer.Allocating = .init(sys.allocator);
    defer aw.deinit();
    aw.writer.print(fmt, args) catch return;
    path_metadata.printText(aw.written());
}

test {
    _ = @import("tests.zig");
}

test "the Zig API" {
    // `tests.zig` compiles every declaration
    var aw: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer aw.deinit();
    var path = Path.empty(try Ia.parse("1-ff00:0:110"));
    try aw.writer.print("{f} {f}", .{ path.src, &path });
    try std.testing.expectEqualStrings("1-ff00:0:110 Hops: Empty Path\n", aw.written());
    try std.testing.expectEqual(-3, errorCode(error.NoPaths));
    try std.testing.expectEqualStrings("no paths", errorMessage(error.NoPaths));
    const start = monotonicMs();
    try std.testing.expect(start > 0 and monotonicMs() >= start);
}
