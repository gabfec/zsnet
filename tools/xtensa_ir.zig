//! Rewrites the LLVM IR of the Xtensa library around a bug of the Xtensa backend of the Zig fork (0.17.0-xtensa).
//!
//! In the release modes Zig gives the functions that are not exported the `private` linkage. Their symbols get the
//! `.L` prefix of the assembler's local labels, but the backend calls them through literal pool entries that keep the
//! name without the prefix, so the object file references symbols that it does not define. clang and rustc give such
//! functions the `internal` linkage, which works. This tool changes `private` into `internal`, and the IR is compiled
//! with `zig cc`, see build.zig and esp32/README.md.
//!
//!   xtensa_ir lib <in.ll> <out.ll>
//!   xtensa_ir compiler_rt <in.ll> <out.ll>
//!
//! With `compiler_rt` (the IR of lib/compiler_rt.zig) it also keeps only the exports for 128-bit integers, which the
//! libgcc of the 32-bit Xtensa chips does not have (__udivti3, __multi3, ...). Zig's compiler-rt exports memcpy,
//! memset, the float functions and others as weak symbols too, which would keep the linker from taking the ones of
//! the ESP-IDF (in ROM and newlib).

const std = @import("std");

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 4 or !(std.mem.eql(u8, args[1], "lib") or std.mem.eql(u8, args[1], "compiler_rt"))) {
        std.debug.print("usage: xtensa_ir lib|compiler_rt <in.ll> <out.ll>\n", .{});
        std.process.exit(2);
    }
    const compiler_rt = std.mem.eql(u8, args[1], "compiler_rt");

    const cwd = std.Io.Dir.cwd();
    const in = try cwd.readFileAlloc(init.io, args[2], arena, .unlimited);
    var out: std.ArrayList(u8) = .empty;
    try out.ensureTotalCapacity(arena, in.len);

    var lines = std.mem.splitScalar(u8, in, '\n');
    var first = true;
    while (lines.next()) |line| {
        if (compiler_rt and isDroppedExport(line)) continue;
        if (!first) try out.append(arena, '\n');
        first = false;
        try out.appendSlice(arena, try rewriteLinkage(arena, line));
    }

    try cwd.writeFile(init.io, .{ .sub_path = args[3], .data = out.items });
}

/// Replaces the `private` linkage of a function or a global by `internal`.
fn rewriteLinkage(arena: std.mem.Allocator, line: []const u8) ![]const u8 {
    // define [linkage] [visibility] ... / declare ...: the linkage is the first word after the keyword
    for ([_][]const u8{ "define private ", "declare private " }) |prefix| {
        if (std.mem.startsWith(u8, line, prefix)) {
            const keyword = prefix[0 .. std.mem.indexOfScalar(u8, prefix, ' ').? + 1];
            return std.mem.concat(arena, u8, &.{ keyword, "internal ", line[prefix.len..] });
        }
    }
    // @name = private [unnamed_addr] constant/global ...
    if (std.mem.startsWith(u8, line, "@")) {
        if (std.mem.indexOf(u8, line, " = private ")) |i| {
            return std.mem.concat(arena, u8, &.{ line[0..i], " = internal ", line[i + " = private ".len ..] });
        }
    }
    return line;
}

/// The exports of compiler-rt are aliases of its private functions: `@__udivti3 = weak_odr hidden alias ...`.
/// Returns true for the ones to leave out, every export but the ones for 128-bit integers.
fn isDroppedExport(line: []const u8) bool {
    if (!std.mem.startsWith(u8, line, "@")) return false;
    const eq = std.mem.indexOf(u8, line, " = ") orelse return false;
    if (std.mem.indexOf(u8, line[eq..], " alias ") == null) return false;
    return !isInt128Helper(line[1..eq]);
}

/// The helpers for 128-bit integers: __udivti3, __multi3, __ashlti3, __clzti2, __udivmodti4, ...
fn isInt128Helper(name: []const u8) bool {
    if (!std.mem.startsWith(u8, name, "__") or name.len < 5) return false;
    const end = name[name.len - 3 ..];
    return end[0] == 't' and end[1] == 'i' and end[2] >= '2' and end[2] <= '4';
}

test "the linkage of private functions and globals becomes internal" {
    const arena = std.testing.allocator;
    const a = try rewriteLinkage(arena, "define private fastcc i32 @t.helper2(i32 %0) unnamed_addr #1 {");
    defer arena.free(a);
    try std.testing.expectEqualStrings("define internal fastcc i32 @t.helper2(i32 %0) unnamed_addr #1 {", a);
    const b = try rewriteLinkage(arena, "@__anon_1 = private unnamed_addr constant [2 x i8] c\"a\\00\", align 1");
    defer arena.free(b);
    try std.testing.expectEqualStrings("@__anon_1 = internal unnamed_addr constant [2 x i8] c\"a\\00\", align 1", b);
    try std.testing.expectEqualStrings("define dso_local i32 @api(i32 %0) {", try rewriteLinkage(arena, "define dso_local i32 @api(i32 %0) {"));
}

test "only the exports of compiler-rt for 128-bit integers are kept" {
    try std.testing.expect(isDroppedExport("@memcpy = weak_odr hidden alias ptr (ptr, ptr, i32), ptr @compiler_rt.memcpy.memcpySmall"));
    try std.testing.expect(isDroppedExport("@__udivdi3 = weak_odr hidden alias i64 (i64, i64), ptr @compiler_rt.udivdi3"));
    try std.testing.expect(!isDroppedExport("@__udivti3 = weak_odr hidden alias i128 (i128, i128), ptr @compiler_rt.udivti3"));
    try std.testing.expect(!isDroppedExport("@__udivmodti4 = weak_odr hidden alias i128 (i128, i128, ptr), ptr @x"));
    try std.testing.expect(!isDroppedExport("@__anon_1 = private unnamed_addr constant [2 x i8] c\"a\\00\", align 1"));
}
