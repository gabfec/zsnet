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

//! Bootstraps the topology of the local AS (DNS discovery and the bootstrap server of the AS) into
//! bootstrapped_topology.json and prints the local IA. Needs a network where DNS bootstrapping is configured.

const zsnet = @import("zsnet");

pub fn main() u8 {
    zsnet.print("\nHello SCION on Linux\n\n", .{});

    const topology_path = "bootstrapped_topology.json";
    zsnet.bootstrap(topology_path) catch {
        zsnet.print("Error: bootstrapping failed\n", .{});
        return 1;
    };

    const topology = zsnet.Topology.fromFile(topology_path) catch {
        zsnet.print("Error: failed to load topology from file\n", .{});
        return 1;
    };
    defer topology.release();

    zsnet.print("The local IA is: {f}\n", .{topology.localIa()});

    zsnet.print("Done\n", .{});
    return 0;
}
