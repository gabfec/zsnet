//! Build script of zsnet, the Zig implementation of the csnet C API.
//!
//!   zig build                      libscion.a for the host (zig-out/lib), optimized for size
//!   zig build -Doptimize=debug     the same with safety checks (also: safe, fast, small)
//!   zig build test                 the unit tests (always Debug, always for the host; -Dtest-filter=<text> for some)
//!   zig build check                compiles everything for Linux, macOS, ESP32-C6 and ESP32-S3 without linking
//!   zig build -Dquic               with the QUIC library (scion/scion_quic.h) in libscion.a
//!   zig build examples             the examples (examples/*.zig, on the Zig API: the module `zsnet`) in zig-out/bin;
//!                                  -Dquic adds the QUIC client; zig build run-<example> -- <args> runs one
//!   zig build test-quic -Dquic-test-libs=<a.a> -Dquic-test-libs=<b.a> ...   the tests of the QUIC library against the C test server
//!                                  of csnet (ngtcp2, picotls, mbedTLS: built by CMake, see tests/quic)
//!   zig build -Dtarget=riscv32-freestanding -Dcpu=esp32c6    for the ESP32-C6 (ESP-IDF)
//!   zig build -Dtarget=xtensa-freestanding -Dcpu=esp32s3     for the ESP32-S3 (needs Espressif's Zig fork)
//!   zig build ... -Dapp=<main.zig> -Dsdkconfig=<sdkconfig.zig>  libscion.a from a Zig program on the module zsnet
//!                                  (the ESP32 firmware, esp32/main/main.zig, see esp32/components/scion)
//!
//! A `freestanding` target is the ESP-IDF: there is no operating system in Zig's view, the C library (newlib), the
//! sockets (lwIP) and the clock come from the ESP-IDF at the final link, see `src/sys/espidf.zig`.

const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    // The library is made for small programs: the default is ReleaseSmall, ask for -Doptimize=fast for speed or
    // -Doptimize=debug for the safety checks. (standardOptimizeOption cannot have a default other than Debug.)
    const optimize = b.option(std.builtin.Optimize, "optimize", "debug, safe, fast or small (default)") orelse .small;
    const strip = b.option(bool, "strip", "Strip the debug info from the library (default: for release modes)") orelse (optimize != .debug);

    const espidf = target.result.os.tag == .freestanding;

    // The QUIC library (src/quic, scion/scion_quic.h) is compiled into libscion.a with -Dquic: one compilation, so it
    // shares the cryptography and the certificate code with the library (csnet has a separate scion_quic library).
    const quic = b.option(bool, "quic", "Also put the QUIC library scion_quic into libscion.a (default: false)") orelse false;

    // The Zig API: the module `zsnet` (src/root.zig without the C API), for the examples, for the ESP32 firmware and for
    // packages that depend on zsnet.
    const zsnet = createModuleWith(b, target, optimize, espidf, strip, .{ .capi = false }, b.path("src/root.zig"));
    b.modules.put(b.graph.arena, "zsnet", zsnet) catch @panic("OOM");

    // The Zig code of an ESP-IDF firmware (esp32/main/main.zig, see esp32/components/scion): with -Dapp, libscion.a is
    // the program (its `export fn app_main`) on the Zig API, without the C API.
    const app = b.option([]const u8, "app", "Build libscion.a from this Zig program on the module zsnet instead of the C API (an ESP-IDF app)");
    const sdkconfig = b.option([]const u8, "sdkconfig", "With -Dapp: the configuration of the ESP-IDF project as Zig file, the module `sdkconfig` of the app");
    const lib_module = if (app) |root|
        appModule(b, target, optimize, espidf, strip, zsnet, root, sdkconfig)
    else
        createModuleWith(b, target, optimize, espidf, strip, .{ .quic = quic }, b.path("src/root.zig"));
    const lib = b.addLibrary(.{
        .name = "scion",
        .linkage = .static,
        .root_module = lib_module,
    });
    // The Xtensa backend of the Zig fork leaves the calls of the functions with `private` linkage undefined in the
    // object file, so on Xtensa the library is compiled from its LLVM IR, see tools/xtensa_ir.zig.
    if (target.result.cpu.arch == .xtensa) {
        b.installArtifact(xtensaLibrary(b, target, optimize, strip, lib));
    } else {
        b.installArtifact(lib);
    }

    // The unit tests run on the host, with the safety checks of the Debug mode.
    const host = b.resolveTargetQuery(.{});
    const test_module = createModule(b, host, .debug, false, false, "src/root.zig");
    // The C headers translated to Zig, so that the tests can compare the layout of the structs of the C API.
    const headers = b.addTranslateC(.{
        .root_source_file = b.path("tests/c_headers.h"),
        .target = host,
        .optimize = .debug,
    });
    headers.addIncludePath(b.path("include"));
    test_module.addImport("c_headers", headers.createModule());
    const test_filters = b.option([]const []const u8, "test-filter", "Run only the tests whose name contains this text") orelse &.{};
    const tests = b.addTest(.{ .root_module = test_module, .filters = test_filters });
    const run_tests = b.addRunArtifact(tests);
    // The tests open the topology files of tests/testdata by their names, see DESIGN.md.
    run_tests.setCwd(b.path("tests/testdata"));
    const test_step = b.step("test", "Run the unit tests");
    test_step.dependOn(&run_tests.step);

    // The tests of the QUIC library: the client of src/quic against the QUIC server of csnet's tests (C, with ngtcp2,
    // picotls and mbedTLS), which CMake builds into the static libraries that are given here.
    const quic_test_libs = b.option([]const []const u8, "quic-test-libs", "The static libraries of the QUIC test server") orelse &.{};
    const quic_test_module = createModule(b, host, .debug, false, false, "src/quic_tests.zig");
    quic_test_module.addImport("c_headers", headers.createModule());
    for (quic_test_libs) |l| quic_test_module.addObjectFile(.{ .cwd_relative = l });
    const quic_tests = b.addTest(.{ .root_module = quic_test_module, .filters = test_filters });
    const run_quic_tests = b.addRunArtifact(quic_tests);
    run_quic_tests.setCwd(b.path("tests/testdata"));
    const quic_test_step = b.step("test-quic", "Run the tests of the QUIC library (needs -Dquic-test-libs)");
    quic_test_step.dependOn(&run_quic_tests.step);

    // `zig build bench-native`: the benchmark of csnet's benchmarks/bench_socket.cc on Zig's Socket instead of the C
    // API, ReleaseFast for the host (src/bench_native.zig)
    const bench = b.addExecutable(.{
        .name = "bench_native",
        .root_module = createModule(b, host, .fast, false, false, "src/bench_native.zig"),
    });
    const bench_step = b.step("bench-native", "Build the benchmark of the Zig Socket (zig-out/bin/bench_native)");
    bench_step.dependOn(&b.addInstallArtifact(bench, .{}).step);

    if (!espidf) addExamples(b, target, optimize, strip, quic, zsnet);

    // `zig build check` compiles every declaration of the library (not only what the C API reaches) for the platforms
    // that are supported, without linking: the quick way to see that the code of one platform still builds.
    const check_step = b.step("check", "Compile all code for Linux, macOS, ESP32-C6 and ESP32-S3");
    const check_targets = [_]struct { query: std.Target.Query, espidf: bool }{
        .{ .query = .{ .cpu_arch = .x86_64, .os_tag = .linux, .abi = .gnu }, .espidf = false },
        .{ .query = .{ .cpu_arch = .aarch64, .os_tag = .macos }, .espidf = false },
        .{ .query = .{ .cpu_arch = .riscv32, .os_tag = .freestanding, .cpu_model = .{ .explicit = &std.Target.riscv.cpu.esp32c6 } }, .espidf = true },
        .{ .query = .{ .cpu_arch = .xtensa, .os_tag = .freestanding, .cpu_model = .{ .explicit = &std.Target.xtensa.cpu.esp32s3 } }, .espidf = true },
    };
    for (check_targets) |t| {
        const check_module = createModule(b, b.resolveTargetQuery(t.query), .small, t.espidf, true, "src/check.zig");
        const check = b.addObject(.{ .name = "check", .root_module = check_module });
        check_step.dependOn(&check.step);
    }
}

/// The example programs of examples/ (csnet's examples on the Zig API).
const examples = [_][]const u8{
    "bootstrapper",
    "choose_path",
    "endhost_api",
    "features",
    "messages",
    "paths",
    "policy",
    "scmp_error",
    "scmp_error_generator",
    "selector",
    "server",
    "timestamps",
    "udp",
};

/// `zig build examples` installs the examples into zig-out/bin as `<name>_example` (and `simple_quic_client` with
/// -Dquic), with zig-out/topology/topology.json, the topology they read (../topology/topology.json from zig-out/bin):
/// topology/topology.json if there is one, topology/topology.default.json otherwise, like the CMake build.
/// `zig build run-<name> -- <arguments>` builds and runs one in zig-out/bin.
fn addExamples(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    strip: bool,
    quic: bool,
    zsnet: *std.Build.Module,
) void {
    const examples_step = b.step("examples", "Build the examples (zig-out/bin/<name>_example, with -Dquic also simple_quic_client)");

    b.dependOnDirectoryContents(b.path("topology"));
    const has_topology = if (b.root.access(b.graph.io, "topology/topology.json", .{})) true else |_| false;
    const topology = b.path(if (has_topology) "topology/topology.json" else "topology/topology.default.json");
    const install_topology = b.addInstallFile(topology, "topology/topology.json");
    examples_step.dependOn(&install_topology.step);

    var names: [examples.len + 1]struct { name: []const u8, exe: []const u8 } = undefined;
    for (examples, names[0..examples.len]) |name, *n| n.* = .{ .name = name, .exe = b.fmt("{s}_example", .{name}) };
    names[examples.len] = .{ .name = "simple_quic_client", .exe = "simple_quic_client" };
    // The QUIC client only with -Dquic, like the QUIC library
    const count = if (quic) names.len else examples.len;

    for (names[0..count]) |n| {
        const module = b.createModule(.{
            .root_source_file = b.path(b.fmt("examples/{s}.zig", .{n.name})),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .single_threaded = true,
            .strip = strip,
        });
        module.addImport("zsnet", zsnet);
        const exe = b.addExecutable(.{ .name = n.exe, .root_module = module });
        const install = b.addInstallArtifact(exe, .{});
        examples_step.dependOn(&install.step);

        const run = b.addRunArtifact(exe);
        run.setCwd(.{ .relative = .{ .base = .install_bin } });
        run.addPassthruArgs();
        run.step.dependOn(&install.step);
        run.step.dependOn(&install_topology.step);
        const run_step = b.step(b.fmt("run-{s}", .{n.name}), b.fmt("Run the example {s} in zig-out/bin (arguments after --)", .{n.name}));
        run_step.dependOn(&run.step);
    }
}

fn createModule(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    espidf: bool,
    strip: bool,
    root: []const u8,
) *std.Build.Module {
    return createModuleWith(b, target, optimize, espidf, strip, .{}, b.path(root));
}

/// The module of a program for the ESP-IDF (-Dapp, the root file is a path of the file system): it imports `zsnet`,
/// `sdkconfig` (-Dsdkconfig: the CONFIG_ values of the project without the prefix, written by
/// esp32/components/scion/sdkconfig_zig.cmake) and `simple_quic_client` (examples/simple_quic_client.zig, the QUIC
/// client of the examples).
fn appModule(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    espidf: bool,
    strip: bool,
    zsnet: *std.Build.Module,
    root: []const u8,
    sdkconfig: ?[]const u8,
) *std.Build.Module {
    const module = createModuleWith(b, target, optimize, espidf, strip, .{}, .{ .cwd_relative = root });
    module.addImport("zsnet", zsnet);
    if (sdkconfig) |path| module.addImport("sdkconfig", b.createModule(.{ .root_source_file = .{ .cwd_relative = path } }));
    const quic_client = b.createModule(.{ .root_source_file = b.path("examples/simple_quic_client.zig") });
    quic_client.addImport("zsnet", zsnet);
    module.addImport("simple_quic_client", quic_client);
    return module;
}

/// libscion.a for the Xtensa chips: the LLVM IR of the library and of Zig's compiler-rt (for the 128-bit integers, which
/// the libgcc of the ESP-IDF does not have), with the `private` linkage changed into `internal` by tools/xtensa_ir.zig,
/// compiled by `zig cc`. `lib` itself is only compiled for its IR.
fn xtensaLibrary(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    strip: bool,
    lib: *std.Build.Step.Compile,
) *std.Build.Step.Compile {
    const tool = b.addExecutable(.{
        .name = "xtensa_ir",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/xtensa_ir.zig"),
            .target = b.graph.host,
            .optimize = .safe,
        }),
    });
    // compiler-rt in its release mode, like Zig compiles it for programs
    const compiler_rt = b.addObject(.{
        .name = "compiler_rt",
        .root_module = b.createModule(.{
            .root_source_file = std.Build.LazyPath.zig_lib.path(b, "compiler_rt.zig"),
            .target = target,
            .optimize = .small,
            .single_threaded = true,
            .strip = true,
            .pic = false,
            .unwind_tables = .none,
            .omit_frame_pointer = true,
        }),
    });

    const fixed = b.addLibrary(.{
        .name = "scion",
        .linkage = .static,
        .root_module = b.createModule(.{ .target = target, .optimize = optimize }),
    });
    const opt_flag: []const u8 = switch (optimize) {
        .debug => "-O0",
        .safe, .fast => "-O2",
        .small => "-Os",
    };
    const parts = [_]struct { []const u8, std.Build.LazyPath }{
        .{ "lib", lib.getEmittedLlvmIr() },
        .{ "compiler_rt", compiler_rt.getEmittedLlvmIr() },
    };
    for (parts) |part| {
        const rewrite = b.addRunArtifact(tool);
        rewrite.addArg(part[0]);
        rewrite.addFileArg(part[1]);
        const ir = rewrite.addOutputFileArg(b.fmt("{s}.ll", .{part[0]}));

        const cc = b.addSystemCommand(&.{ b.graph.zig_exe, "cc", "-target", "xtensa-freestanding" });
        cc.addArgs(&.{ b.fmt("-mcpu={s}", .{target.result.cpu.model.name}), opt_flag, "-ffunction-sections", "-fdata-sections" });
        if (!strip) cc.addArg("-g");
        cc.addArg("-c");
        cc.addFileArg(ir);
        cc.addArg("-o");
        fixed.root_module.addObjectFile(cc.addOutputFileArg(b.fmt("{s}.o", .{part[0]})));
    }
    return fixed;
}

fn createModuleWith(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    espidf: bool,
    strip: bool,
    options: struct {
        /// The QUIC library in libscion.a (its C API)
        quic: bool = false,
        /// The C API (`export fn`), without it the module is only the Zig API
        capi: bool = true,
    },
    root: std.Build.LazyPath,
) *std.Build.Module {
    const config = b.addOptions();
    config.addOption(bool, "espidf", espidf);
    config.addOption(bool, "quic", options.quic);
    config.addOption(bool, "capi", options.capi);

    const module = b.createModule(.{
        .root_source_file = root,
        .target = target,
        .optimize = optimize,
        // The C library of the host. The ESP-IDF's is linked by the IDF itself.
        .link_libc = !espidf,
        .single_threaded = true,
        .strip = strip,
        // Position independent code, so that the library can be linked into the PIE executables of the distributions.
        .pic = !espidf,
        .unwind_tables = .none,
        .omit_frame_pointer = true,
    });
    module.addOptions("config", config);
    return module;
}
