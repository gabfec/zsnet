//! The loop of csnet's benchmarks/bench_socket.cc on Zig's `Socket` instead of the C API (`zig build bench-native`):
//! the same timing loop as ../.compare/native/bench_native.c and rust-native, so that the four libraries are compared
//! through their native interfaces.
//!
//! Per size: 20000 rounds of warm-up, then 5 samples of 0.5 s in batches of 1000 rounds; the median is printed in ns
//! per round (one send and one receive over loopback, in the same thread).
//!
//!   zig-out/bin/bench_native <name> <topology.json>

const std = @import("std");
const sys = @import("sys.zig");
const Socket = @import("data_plane/socket.zig").Socket;
const Topology = @import("control_plane/topology.zig").Topology;
const Network = @import("control_plane/network.zig").Network;

const SIZES = [_]usize{ 64, 512, 1400 };

fn nowNs() f64 {
    var ts: std.c.timespec = undefined;
    _ = std.c.clock_gettime(.MONOTONIC, &ts);
    return @as(f64, @floatFromInt(ts.sec)) * 1e9 + @as(f64, @floatFromInt(ts.nsec));
}

var data: [1500]u8 = @splat(0);
var buf: [1500]u8 = @splat(0);

const Ctx = struct {
    sender: *Socket,
    receiver: *Socket,
    dst: @import("addr.zig").SocketAddr,
    ia: @import("ia.zig").Ia,

    fn round(c: *Ctx, size: usize) !void {
        const out = [_]sys.iovec_const{.{ .base = &data, .len = size }};
        if (try c.sender.sendMsgV(&out, .{ .addr = c.dst }, c.ia, null, 0) != size) return error.Short;
        const in = [_]sys.iovec{.{ .base = &buf, .len = buf.len }};
        if ((try c.receiver.recvMsg(&in, null, 0, null)).len != size) return error.Short;
    }
};

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len < 3) {
        std.debug.print("usage: bench_native <name> <topology.json>\n", .{});
        std.process.exit(2);
    }
    const topology = try Topology.fromFile(args[2]);
    var network = Network.init(topology);
    const sender = try Socket.create(std.posix.AF.INET, std.posix.SOCK.DGRAM, 17, &network);
    const receiver = try Socket.create(std.posix.AF.INET, std.posix.SOCK.DGRAM, 17, &network);
    const any: @import("addr.zig").SocketAddr = .{ .ip = .{ .v4 = .{ 127, 0, 0, 1 } }, .port = 0 };
    try sender.bind(any);
    try receiver.bind(any);
    var c: Ctx = .{ .sender = sender, .receiver = receiver, .dst = try receiver.localAddr(), .ia = topology.localIa() };

    for (SIZES) |size| {
        for (0..20000) |_| try c.round(size);
        var samples: [5]f64 = undefined;
        for (&samples) |*sample| {
            const start = nowNs();
            var n: usize = 0;
            var elapsed: f64 = 0;
            while (elapsed < 0.5e9) {
                for (0..1000) |_| try c.round(size);
                n += 1000;
                elapsed = nowNs() - start;
            }
            sample.* = elapsed / @as(f64, @floatFromInt(n));
        }
        std.mem.sort(f64, &samples, {}, std.sort.asc(f64));
        std.debug.print("{s}/{d} {d:.0}\n", .{ args[1], size, samples[2] });
    }
}
