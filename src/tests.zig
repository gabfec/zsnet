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

//! The unit tests: this file lists every module of the library, so that `zig build test` runs the `test` blocks of
//! all of them (and compiles all their declarations, which checks the signatures of the modules that are not
//! implemented yet).
//!
//! Test conventions (see DESIGN.md): the tests of a module are `test` blocks at the bottom of its file, or in
//! `<module>_tests.zig` next to it, imported at the bottom of the module (`test { _ = @import("x_tests.zig"); }`).
//! The names are the ones of the cmocka tests of csnet (`tests/unit/**`) without `test_`, or the ones of the Rust tests
//! of rsnet. The topology files of the tests are opened by their names, the working directory of the test run is
//! `tests/testdata` (set in build.zig).

const std = @import("std");
const config = @import("config");

/// Compiles every declaration of the namespace and of the types in it, including their methods (`std.testing.refAllDecls`
/// is for test builds only and not recursive).
fn refAll(comptime T: type) void {
    @setEvalBranchQuota(10000);
    inline for (comptime std.meta.declarations(T)) |name| {
        const decl = @field(T, name);
        if (@TypeOf(decl) == type) {
            switch (@typeInfo(decl)) {
                .@"struct", .@"enum", .@"union", .@"opaque" => refAll(decl),
                else => {},
            }
        } else {
            _ = &@field(T, name);
        }
    }
}

/// References every declaration of every module, which compiles them (`src/check.zig` does it for `zig build check`).
pub fn referenceAll() void {
    // The Zig API
    refAll(@import("root.zig"));
    refAll(@import("sys.zig"));
    refAll(@import("error.zig"));
    refAll(@import("ia.zig"));
    refAll(@import("addr.zig"));
    refAll(@import("util/sockaddr.zig"));
    refAll(@import("common/hop_field.zig"));
    refAll(@import("common/info_field.zig"));
    refAll(@import("common/as_entry.zig"));
    refAll(@import("common/path_segment.zig"));
    refAll(@import("common/path_collection.zig"));
    refAll(@import("data_plane/path.zig"));
    refAll(@import("data_plane/packet.zig"));
    refAll(@import("data_plane/udp.zig"));
    refAll(@import("data_plane/checksum.zig"));
    refAll(@import("data_plane/scmp.zig"));
    refAll(@import("data_plane/selector.zig"));
    refAll(@import("data_plane/underlay.zig"));
    refAll(@import("data_plane/timestamp.zig"));
    refAll(@import("data_plane/socket.zig"));
    refAll(@import("data_plane/path_cache.zig"));
    refAll(@import("control_plane/path_metadata.zig"));
    refAll(@import("control_plane/topology.zig"));
    refAll(@import("control_plane/control_plane.zig"));
    refAll(@import("control_plane/control_service/control_service.zig"));
    refAll(@import("control_plane/control_service/topology_file.zig"));
    refAll(@import("control_plane/network.zig"));
    refAll(@import("control_plane/network_trcs.zig"));
    refAll(@import("control_plane/pki/der.zig"));
    refAll(@import("control_plane/pki/cert.zig"));
    refAll(@import("control_plane/pki/cert_chain.zig"));
    refAll(@import("control_plane/pki/trc.zig"));
    refAll(@import("control_plane/segment.zig"));
    refAll(@import("control_plane/path_fetch.zig"));
    refAll(@import("control_plane/graph.zig"));
    refAll(@import("control_plane/policy.zig"));
    refAll(@import("control_plane/grpc.zig"));
    refAll(@import("control_plane/http2.zig"));
    refAll(@import("control_plane/hpack.zig"));
    refAll(@import("control_plane/huffman.zig"));
    refAll(@import("control_plane/json.zig"));
    refAll(@import("control_plane/protobuf.zig"));
    refAll(@import("control_plane/proto.zig"));
    refAll(@import("control_plane/inflate.zig"));
    refAll(@import("capi/types.zig"));
    refAll(@import("quic/crypto.zig"));
    refAll(@import("quic/ranges.zig"));
    refAll(@import("quic/tls.zig"));
    refAll(@import("quic/conn.zig"));
    refAll(@import("quic/connection.zig"));
    refAll(@import("capi/topology.zig"));
    refAll(@import("capi/network.zig"));
    if (!config.espidf) {
        refAll(@import("control_plane/dns.zig"));
        refAll(@import("control_plane/http1.zig"));
        refAll(@import("control_plane/bootstrapper.zig"));
        refAll(@import("capi/bootstrap.zig"));
    }
}

test {
    referenceAll();
}

test "the tests run in tests/testdata" {
    const sys = @import("sys.zig");
    const json = try sys.readFile("minimal.json");
    defer sys.allocator.free(json);
    try std.testing.expect(json.len > 0);
}
