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

//! A QUIC client over SCION (`zsnet.quic`): sends a message on a bidirectional stream, finishes the stream and prints
//! the answer of the server. By default it talks to the helloquic server of scion-apps (scripts/run-quic-server.sh),
//! which answers "gotcha: <message>". Built with -Dquic. The ESP32 firmware (esp32/main/main.zig) runs the same client
//! through `simpleQuicClient`.
//!
//!   simple_quic_client [-t topology.json] [-c ca.pem] [-s server_name] [-d]

const std = @import("std");
const zsnet = @import("zsnet");

const REMOTE_AS = "2-ff00:0:222";
const REMOTE_HOST = "fd00:f00d:cafe::7f00:55";
const REMOTE_PORT = 31003;
const ALPN = "hello-quic";
const MESSAGE = "Hello QUIC";
const SCION_TOPO_PATH = "../topology/topology.json";
const TIMEOUT_MS = 10000;

/// The settings of the command line; the ALPN is always `ALPN`.
pub const Settings = struct {
    topology_path: []const u8 = SCION_TOPO_PATH,
    ca_pem: ?[]const u8 = null,
    server_name: ?[]const u8 = null,
    /// The local address of the socket (the ESP32 gives the address of its network interface), otherwise any address.
    local_addr: ?zsnet.SocketAddr = null,
    debug: bool = false,
};

const Client = struct {
    topology: *zsnet.Topology,
    network: zsnet.Network,
    conn: *zsnet.quic.Connection,
    start: i64,

    /// Milliseconds of the monotonic clock (the library's, which the ESP32 has too).
    fn timestamp() i64 {
        return zsnet.monotonicMs();
    }

    /// Connects to the server, then queues the message and the end of the stream: they are sent as soon as the
    /// handshake is done.
    fn init(c: *Client, settings: Settings) zsnet.Error!void {
        c.topology = zsnet.Topology.fromFile(settings.topology_path) catch |err| {
            zsnet.print("create_network: could not create network (code: {d})\n", .{zsnet.errorCode(err)});
            return err;
        };
        errdefer c.topology.release();
        c.network = zsnet.Network.init(c.topology);
        errdefer c.network.deinit();

        const remote_addr: zsnet.SocketAddr = .{ .ip = zsnet.Ip.parse(REMOTE_HOST).?, .port = REMOTE_PORT };

        c.start = timestamp();
        c.conn = connect(&c.network, remote_addr, REMOTE_AS, settings) catch |err| {
            zsnet.print("connect_conn: could not connect (code: {d})\n", .{zsnet.errorCode(err)});
            return err;
        };
        errdefer c.conn.close();

        c.conn.write(MESSAGE) catch |err| {
            zsnet.print("Connection.write: could not write (code: {d})\n", .{zsnet.errorCode(err)});
            return err;
        };

        c.conn.shutdown() catch |err| {
            zsnet.print("Connection.shutdown: could not finish the stream (code: {d})\n", .{zsnet.errorCode(err)});
            return err;
        };
    }

    fn deinit(c: *Client) void {
        c.conn.close();
        c.network.deinit();
        c.topology.release();
    }

    /// Reads the answer of the server until it finishes the stream.
    fn read(c: *Client) zsnet.Error!void {
        var buf: [512]u8 = undefined;
        var len: usize = 0;
        var established = false;

        while (true) {
            c.conn.wait(100) catch |err| if (err != error.QuicClosed) {
                zsnet.print("Connection.wait: connection failed (code: {d})\n", .{zsnet.errorCode(err)});
                return err;
            };

            if (!established and c.conn.isEstablished()) {
                established = true;
                zsnet.print("QUIC handshake done ({d} ms), sent \"{s}\"\n", .{ timestamp() - c.start, MESSAGE });
            }

            if (c.conn.read(buf[len .. buf.len - 1])) |n| {
                if (n == 0) break; // the server finished the stream
                len += n;
                continue;
            } else |err| {
                if (len == buf.len - 1) break;
                if (err != error.WouldBlock) {
                    zsnet.print("Connection.read: could not read (code: {d})\n", .{zsnet.errorCode(err)});
                    return err;
                }
                if (timestamp() - c.start > TIMEOUT_MS) {
                    zsnet.print("ERROR: no answer after {d} ms\n", .{TIMEOUT_MS});
                    return error.Timeout;
                }
            }
        }

        zsnet.print("received \"{s}\" ({d} ms)\n", .{ buf[0..len], timestamp() - c.start });
    }
};

/// Opens a SCION socket, connects it and starts the QUIC handshake (the connection owns the socket).
fn connect(network: *const zsnet.Network, remote_addr: zsnet.SocketAddr, remote_ia: []const u8, settings: Settings) zsnet.Error!*zsnet.quic.Connection {
    const ia = try zsnet.Ia.parse(remote_ia);
    return zsnet.quic.Connection.connect(network, remote_addr, ia, .{
        .alpn = ALPN,
        .server_name = settings.server_name,
        .ca_pem = settings.ca_pem,
        .local_addr = settings.local_addr,
        .debug = settings.debug,
    });
}

/// Connects to the server (REMOTE_AS, REMOTE_HOST, REMOTE_PORT), sends MESSAGE, finishes the stream and prints the
/// answer.
pub fn simpleQuicClient(settings: Settings) zsnet.Error!void {
    var c: Client = undefined;
    try c.init(settings);
    defer c.deinit();
    return c.read();
}

fn usage(program: []const u8) noreturn {
    std.debug.print("Usage: {s} [-t topology.json] [-c ca.pem] [-s server_name] [-d]\n", .{program});
    std.process.exit(1);
}

pub fn main(init: std.process.Init) u8 {
    const args = init.minimal.args.toSlice(init.arena.allocator()) catch return 1;
    const program = if (args.len > 0) args[0] else "simple_quic_client";
    var settings: Settings = .{};

    // The options of getopt "t:c:s:d": flags may be combined ("-dt file") and a value may follow its option directly
    // ("-tfile"); the arguments that are not options are ignored.
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--")) break;
        if (arg.len < 2 or arg[0] != '-') continue;
        var j: usize = 1;
        while (j < arg.len) : (j += 1) {
            const opt = arg[j];
            switch (opt) {
                'd' => settings.debug = true, // QUIC packet log
                't', 'c', 's' => {
                    const value = if (j + 1 < arg.len) arg[j + 1 ..] else blk: {
                        i += 1;
                        if (i == args.len) {
                            std.debug.print("{s}: option requires an argument -- '{c}'\n", .{ program, opt });
                            usage(program);
                        }
                        break :blk args[i];
                    };
                    switch (opt) {
                        't' => settings.topology_path = value, // topology.json of the local AS
                        // verify the server with these CA certificates (PEM)
                        'c' => settings.ca_pem = std.Io.Dir.cwd().readFileAlloc(init.io, value, init.arena.allocator(), .unlimited) catch {
                            std.debug.print("could not read {s}\n", .{value});
                            std.process.exit(1);
                        },
                        's' => settings.server_name = value, // server name (SNI), checked against the certificate with -c
                        else => unreachable,
                    }
                    break;
                },
                else => {
                    std.debug.print("{s}: invalid option -- '{c}'\n", .{ program, opt });
                    usage(program);
                },
            }
        }
    }

    simpleQuicClient(settings) catch return 1;
    return 0;
}
