// Copyright 2025 ETH Zurich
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

//! Shows some more features of the socket: sending without being connected, the error of sending on a socket that is
//! not connected, and socket options. Needs a running scripts/run-testserver.sh.

const std = @import("std");
const zsnet = @import("zsnet");

const SOL_SOCKET = std.posix.SOL.SOCKET;

fn fail(what: []const u8, err: zsnet.Error) u8 {
    zsnet.print("{s} failed: (code {d}, '{s}')\n", .{ what, zsnet.errorCode(err), zsnet.errorMessage(err) });
    return 1;
}

pub fn main() u8 {
    const topology = zsnet.Topology.fromFile("../topology/topology.json") catch |err| {
        zsnet.print("ERROR: Topology init failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return 1;
    };
    defer topology.release();

    var network = zsnet.Network.init(topology);
    defer network.deinit();

    const dst_addr: zsnet.SocketAddr = .{ .ip = zsnet.Ip.parse("fd00:f00d:cafe::7f00:55").?, .port = 31000 };
    const dst_ia = zsnet.Ia.parse("2-ff00:0:222") catch unreachable;

    const socket = zsnet.Socket.open(.inet, .udp, &network) catch |err| return fail("Socket.open", err);
    defer socket.destroy();

    const msg = "Hello!";

    // Unbound, non-connected socket
    _ = socket.sendTo(msg, dst_addr, dst_ia, null) catch |err| return fail("Socket.sendTo", err);

    if (socket.send(msg)) |sent| {
        zsnet.print("Socket.send should have failed, but sent {d} bytes\n", .{sent});
        return 1;
    } else |err| if (err != error.NotConnected) {
        zsnet.print("Socket.send should have failed with error.NotConnected, but got: (code {d}, '{s}')\n", .{ zsnet.errorCode(err), zsnet.errorMessage(err) });
        return 1;
    }

    // Unbound, connected socket
    socket.connect(dst_addr, dst_ia) catch |err| return fail("Socket.connect", err);

    // Bound, connected socket
    _ = socket.send(msg) catch |err| return fail("Socket.send", err);

    _ = socket.getOption(c_int, SOL_SOCKET, std.posix.SO.ERROR) catch |err| return fail("Socket.getOption", err);

    socket.setOption(SOL_SOCKET, std.posix.SO.BROADCAST, @as(c_int, 1)) catch |err| return fail("Socket.setOption", err);

    const broadcast = socket.getOption(c_int, SOL_SOCKET, std.posix.SO.BROADCAST) catch |err| return fail("Socket.getOption", err);
    if (broadcast != 1) {
        zsnet.print("socket option value not correct\n", .{});
        return 1;
    }

    zsnet.print("\nDone.\n", .{});
    return 0;
}
