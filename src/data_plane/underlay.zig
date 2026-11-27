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

//! Finding the source address of the host towards an underlay address (csnet: lib/data_plane/underlay.c).

const std = @import("std");
const sys = @import("../sys.zig");
const Error = @import("../error.zig").Error;
const addr = @import("../addr.zig");
const SocketAddr = addr.SocketAddr;
const sockaddr = @import("../util/sockaddr.zig");

/// The local address the host would use to reach `underlay` (a connected UDP socket and `getsockname`, which sends
/// nothing). The port is the one the system chose for the socket. `error.Generic` if it cannot be determined.
pub fn probe(underlay: SocketAddr) Error!SocketAddr {
    const family = addr.AddrFamily.of(underlay.ip);
    const fd = sys.socketFd(family.toRaw(), sys.SOCK_DGRAM, 0);
    if (fd == -1) return error.Generic;
    defer _ = sys.closeFd(fd);

    const raw = sockaddr.toRaw(underlay);
    var ret: c_int = undefined;
    while (true) {
        ret = sys.connectFd(fd, raw.ptr(), raw.len);
        if (ret == -1 and sys.errno() == sys.EINTR) continue;
        break;
    }
    if (ret != 0) return error.Generic;

    var storage = std.mem.zeroes(sys.sockaddr_storage);
    var len: sys.socklen_t = @sizeOf(sys.sockaddr_storage);
    if (sys.getsocknameFd(fd, @ptrCast(&storage), &len) != 0) return error.Generic;
    return sockaddr.fromRaw(@ptrCast(&storage), len) catch error.Generic;
}

test "underlay_probe_ipv4_loopback" {
    const remote: SocketAddr = .{ .ip = .{ .v4 = .{ 127, 0, 0, 1 } }, .port = 30042 };
    const local = try probe(remote);
    // Connecting to a loopback address selects a loopback source address.
    try std.testing.expect(local.ip == .v4);
    try std.testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, &local.ip.v4);
}

// test_underlay_probe_unknown_address_family is not ported: a `SocketAddr` cannot have an unknown address family.
