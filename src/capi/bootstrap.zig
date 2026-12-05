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

//! C API: the bootstrapper. Owner: NET. Not built on the ESP32 (see root.zig).
//!
//! Exports (include/scion/scion_topology.h): scion_bootstrap

const std = @import("std");
const sys = @import("../sys.zig");
const err = @import("../error.zig");
const bootstrapper = @import("../control_plane/bootstrapper.zig");

comptime {
    if (!sys.has_dns) @compileError("no bootstrapper on this platform");
}

/// Tries to automatically bootstrap the topology and store it in the file `topology_path`.
pub export fn scion_bootstrap(topology_path: ?[*:0]const u8) callconv(.c) c_int {
    const path = topology_path orelse return err.code(error.FileNotFound);
    return err.toCode(bootstrapper.bootstrap(std.mem.span(path)));
}

test "scion_bootstrap without a path" {
    try std.testing.expectEqual(err.code(error.FileNotFound), scion_bootstrap(null));
}
