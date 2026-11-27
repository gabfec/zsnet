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

//! zsnet: the Zig implementation of the C API of csnet. This file is the root of the static library `libscion.a`:
//! it pulls in the modules that export the C symbols (`src/capi/*.zig`).
//!
//! See DESIGN.md for the module map and the contracts between the modules.

const std = @import("std");
const builtin = @import("builtin");
const config = @import("config");

/// Release builds of the library drop the panic messages (and with them the formatting code and the stack trace
/// machinery of std.debug), which is what a small library for C programs and microcontrollers wants.
pub const panic = if (builtin.mode == .debug) std.debug.FullPanic(std.debug.defaultPanic) else std.debug.no_panic;

// The modules with `export fn` and `export var`: referencing them is what puts the symbols into the library.
comptime {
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
    // The QUIC library (-Dquic), which uses the C API of the library like csnet's scion_quic does
    if (config.quic) _ = @import("quic/root.zig");
}

test {
    _ = @import("tests.zig");
}
