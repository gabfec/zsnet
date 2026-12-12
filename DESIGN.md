# zsnet design

zsnet is a Zig port of `../csnet` (the C implementation of SCION for end hosts and microcontrollers). The Rust port
`../rsnet` is finished and is the best reference for what every module must do (read its source next to the C source:
the C source is the specification, rsnet shows a complete, tested reading of it). Rules:

* The **C API is unchanged**: the headers in `include/scion/*.h` are copied verbatim from csnet, and the Zig library
  (`libscion.a`) exports exactly those symbols from `src/capi/*.zig`. The command line tools (`cmd/*.c`) and the e2e
  tests (`tests/e2e/*.c`) stay in C and are built by CMake against the Zig library.
* The **Zig API** is the module `zsnet` (`src/root.zig`, built without the C API: see "The Zig API" below). The
  examples (`examples/*.zig`, csnet's examples with the same arguments and output) are Zig programs on it, built by
  `zig build examples`; they must not use the C API.
* The library itself is plain Zig on the platform layer `src/sys.zig`. There are **no dependencies**: no C library
  code, no package of the Zig package manager (the firmware build has no network access), only `std` where it is small:
  HTTP/2 + HPACK + gRPC framing, a protobuf reader, DNS messages, an HTTP/1.1 client and gzip inflate are written
  here (the C library has nghttp2, protobuf-c, curl and zlib).
* Unit tests are Zig `test` blocks (`zig build test`). Every test case of the corresponding C test in
  `../csnet/tests/unit/**` must be ported (keep the name, minus `test_`); the tests that rsnet added for its own code
  (HPACK, HTTP/2, gRPC, DNS, bootstrapper, ...) are ported as well. `list.c` and `map.c` of csnet do not exist here (Zig
  has `ArrayList` and `AutoHashMapUnmanaged`), so their tests are dropped. Behaviour (error codes, edge cases) must
  stay identical to the C code; read the C source of your module carefully, including the comments.
* Size and ESP32 matter: the library is built `ReleaseSmall` and single threaded by default, it must compile for the
  ESP32-C6 (`riscv32-freestanding`, `-Dcpu=esp32c6`) and the ESP32-S3 (`xtensa-freestanding`, `-Dcpu=esp32s3`; needs
  the Zig fork kassane/zig-espressif-bootstrap 0.17.0-xtensa, with Espressif's LLVM) as well as for Linux and macOS. Avoid `std` code that pulls in much code (for
  example `std.json`, `std.http`, `std.fmt` with many different formats: prefer a few `Writer.print` calls with simple
  formats), and anything that needs an operating system outside `sys.zig`.
* `zig build test` and `zig build check` must pass at all times for the files you touch.

## Toolchain and commands

Zig is the fork 0.17.0-xtensa (a full Zig with Xtensa and RISC-V backends): `/home/gfeceoru/zig-esp/zig/zig` (put it
into the `PATH`). The standard library changes a lot between Zig versions: **read the source in
`/home/gfeceoru/zig-esp/zig/lib/std` before you use an API**, do not rely on what you remember (see "Zig 0.17 notes").

```
zig build                               libscion.a in zig-out/lib (ReleaseSmall, host)
zig build -Doptimize=debug|safe|fast|small   (default small; strip with -Dstrip=false to keep the debug info)
zig build test                          all unit tests (Debug, host); -Dtest-filter=<text> runs only matching tests
zig build check                         compiles ALL declarations (not just what is reachable from the C API) for
                                        x86_64-linux, aarch64-macos, riscv32 esp32c6 and xtensa esp32s3, no linking
zig build examples [-Dquic]             the examples (examples/*.zig) in zig-out/bin, zig-out/topology/topology.json
zig build run-<example> -- <args>       builds and runs an example in zig-out/bin (it reads ../topology/topology.json)
zig build -Dtarget=riscv32-freestanding -Dcpu=esp32c6      the library for the ESP32-C6
zig build -Dtarget=xtensa-freestanding  -Dcpu=esp32s3      the library for the ESP32-S3
cmake -B build -DBUILD_TESTS=ON -DBUILD_CMD=ON && cmake --build build && ctest -L unit
cd esp32 && idf.py set-target esp32c6 && idf.py build     the firmware (needs the ESP-IDF; see esp32/README.md)
```

`zig build check` is important: Zig only compiles what is referenced, so a stub or a mistake in code that a platform
does not reach stays hidden. The check references every declaration, including the methods of the types.

## Module map (owner = who writes it)

`stub` means the file exists with the pinned declarations and `@panic("not implemented")` bodies (the owner replaces
the bodies and may add private helpers and public declarations, but must not change a pinned signature without telling
the lead); `done` means it is complete.

```
src/root.zig, tests.zig, check.zig, sys.zig, sys/{posix,espidf,linux_ext}.zig   platform layer, done (design phase)
src/error.zig                                           done
src/ia.zig (parse is a stub), addr.zig, util/sockaddr.zig            FOUND
src/common/{hop_field,info_field,as_entry,path_segment,path_collection}.zig      FOUND  (as_entry, path_segment: done)
src/data_plane/{path,packet}.zig                        FOUND
src/capi/util.zig, capi/types.zig (done)                FOUND

src/control_plane/{topology,network,segment,path_fetch}.zig       NET   (network.zig is done, topology has retain/release)
src/control_plane/{grpc,http2,hpack,huffman,protobuf,proto,inflate}.zig      NET
src/control_plane/{dns,http1,bootstrapper}.zig          NET (not built on the ESP32)
src/capi/{topology,network,bootstrap}.zig               NET

src/control_plane/{graph,policy,path_metadata}.zig      PATHS   (path_metadata's types and deinit are done)
src/capi/{path,policy}.zig                              PATHS   (including scion_path_collection_fetch, which calls NET's fetch)

src/data_plane/{udp,scmp,selector,underlay,socket,timestamp}.zig     SOCKET
src/capi/{selector,scmp,socket,timestamp}.zig           SOCKET
```

Tests of csnet to port: FOUND `test_hop_field`, `test_info_field`, `test_isd_as`, `test_addr`, `test_packet`, `test_path`
(path_collection: the tests of rsnet's `common/path_collection.rs`); NET `test_topology`, `test_segment` (+ the tests of
rsnet for grpc/hpack/proto/dns/bootstrapper); PATHS `test_graph`, `test_path_metadata`, `test_policy`; SOCKET `test_udp`,
`test_scmp`, `test_selector`, `test_underlay`, `test_timestamp`, `test_socket` with `socket_fixture` (a pair of sockets
on the loopback and a fake border router in the tests, as in `data_plane/socket_fixture.rs` of rsnet).

The Rust reference of each area: FOUND `error.rs ia.rs addr.rs util/sockaddr.rs common/* data_plane/{path,packet}.rs
ffi/util.rs`; NET `control_plane/{topology,network,segment,path_fetch,grpc,proto,bootstrapper}.rs ffi/{topology,network,
bootstrap}.rs`; PATHS `control_plane/{graph,policy,path_metadata}.rs ffi/{path,policy}.rs`; SOCKET
`data_plane/{udp,scmp,selector,underlay,socket,timestamp}.rs ffi/{scmp,selector,socket,timestamp}.rs`. Where the Rust
code is "stricter than csnet" (topology validation, SRV ordering, search domain from /etc/resolv.conf) follow rsnet,
the differences are listed in `../rsnet/README.md`.

## Contracts

### Errors (`src/error.zig`, done)

Every fallible function returns `Error!T`. `Error` is an error set with one member per `enum scion_error` code; the
member for `SCION_ERR_MEM_ALLOC_FAIL` is called `OutOfMemory`, so `try list.append(gpa, x)` needs no conversion.
`error.code(e)` gives the negative C code, `error.fromCode`, `error.message`, `error.strerror(code)` (what
`scion_strerror` returns), `error.toCode(result)` (0 or the code: the return value of most `export fn`s). Do not use
`anyerror` or errors of std in signatures of the library: map them to a member of `Error` at the point where they
occur (`catch return error.Generic`).

### Memory (`sys.allocator`)

ONE allocator, `sys.allocator`, backed by malloc/realloc/free of the C library (the same heap on every platform, and the
heap of the C programs: the C API gives out memory that the caller releases with `free()`, and takes memory that
the library releases). Every module has `const gpa = sys.allocator;`; no function takes an allocator parameter (the
tests use `std.testing.allocator` only for their own scratch data). Structs that own memory have `deinit()` and say in
a doc comment which slices are allocated with `gpa`. Use the unmanaged containers (`std.ArrayList(T)` is unmanaged:
`.empty`, `list.append(gpa, x)`, `list.deinit(gpa)`; `std.AutoHashMapUnmanaged`). Memory that is handed to C uses
`sys.cMalloc` / `sys.cFree` (same heap, spelled for clarity). malloc only guarantees 16 bytes of alignment: no type
of the library needs more. The allocator does not detect leaks (it is malloc): run the test binary under valgrind
where it is available, and free what a test allocates.

### The platform layer (`src/sys.zig`, done)

The ONLY place that knows the platform. Three backends with the same declarations: `sys/posix.zig` (Linux and macOS,
through `std.c`), `sys/espidf.zig` (lwIP, newlib and the VFS of the ESP-IDF, declared by hand: Zig sees a
`freestanding` target), `sys/linux_ext.zig` (the error queue and the kernel timestamps, `sys.ext`, only under
`if (sys.is_linux)`). It offers: the socket types and constants (flags that a platform does not have are 0: `MSG_ERRQUEUE`,
`MSG_CONFIRM`, ...), the thin socket functions returning the raw C results (`sys.socketFd`, `sendmsgFd`, `recvmsgFd`,
`pollFds`, ..., `-1` and `sys.errno()` on failure), clocks (`sys.realtime()`, `sys.monotonicNs()`), `sys.localtime`,
files (`sys.readFile`, `sys.writeFile`), output (`sys.print`, `sys.eprint`: stdio of the C library, like csnet),
`sys.has_dns` and the namespace `sys.dns` (`resQuery`, `hostname`; empty on the ESP32). **Do not call `std.c`,
`std.posix`, `std.fs`, `std.net` or `std.Io` for anything with an operating system effect outside `sys.zig` and
`src/sys/`.** If you need something that is missing, add it to the three backends (and keep `zig build check` green); tell
the lead in your report. Struct field names are the ones of `std.c` (`msghdr.iov`, `cmsghdr.len`, `timespec.sec`,
...); `cmsghdr.len` is a usize or a u32 depending on the platform: always `@intCast`.

`config.espidf` (a build option, `sys.is_espidf`) is true for `freestanding` targets. The bootstrapper
(`control_plane/{dns,http1,bootstrapper}.zig`, `capi/bootstrap.zig`) has `comptime { if (!sys.has_dns) @compileError }` and
is only referenced under `if (!sys.has_dns)`/`!config.espidf` (root.zig and tests.zig already do it).

### The C handles and `export fn`

The public headers only forward-declare the handles, so they are Zig types behind pointers:

| C type | Zig pointee |
|---|---|
| `struct scion_path *` | `data_plane/path.zig` `Path`, individually allocated with `gpa.create(Path)`; the address is stable while the path is in a `PathCollection` |
| `struct scion_path_collection *` | `common/path_collection.zig` `PathCollection`, allocated with `gpa.create` |
| `struct scion_topology *` | `control_plane/topology.zig` `Topology`, reference counted: `scion_topology_free` = `release()`; every `Network` holds a reference, so freeing the topology before the network is fine |
| `struct scion_network *` | `control_plane/network.zig` `Network` (allocated with `gpa.create`) |
| `struct scion_socket *` | `data_plane/socket.zig` `Socket` (created by `Socket.create`, freed by `Socket.destroy`) |

`export fn scion_x(...) callconv(.c) T` with exactly the parameter types of the header (pointers to the Zig types above
are fine in `export fn`; `struct sockaddr *` is `*sys.sockaddr`; callbacks and structs that the header defines are the
`extern struct`s of `capi/types.zig`, done and checked against the translated headers by a test). Null pointers where
csnet `assert`s are `std.debug.assert`ed only. Only the symbols of the headers (plus `scion_selector_default`, which
csnet exports from its internal `selector.h`, and `scion_addr_parse`/`scion_addr_from_ip` of `internal/util/addr.h`)
are exported; the SCMP helpers `scion_scmp_get_type` & co. are internal in csnet since commit 990cc9d: not exported.
Exports per owner are listed at the top of each `capi/*.zig` file:

```
FOUND  scion_strerror scion_ia_parse scion_ia_str scion_ia_print scion_addr_print scion_addr_parse scion_addr_from_ip
NET    scion_topology_from_file scion_topology_get_local_ia scion_topology_free scion_network scion_network_free
       scion_network_get_local_addr_family scion_bootstrap
PATHS  scion_path_reverse scion_path_get_numhops scion_path_is_down scion_path_set_router_alert scion_path_free
       scion_path_get_metadata scion_path_print scion_path_print_metadata scion_path_collection_{free,find,pop,first,sort,
       filter,size,as_array,print,fetch} scion_policy_{highest_mtu,least_hops,lowest_latency,highest_bandwidth} (export const)
       scion_policy_min_mtu
SOCKET scion_socket scion_bind scion_connect scion_send scion_sendto scion_sendmsg scion_recv scion_recvfrom scion_recvmsg
       scion_close scion_getsockopt scion_setsockopt scion_getsockname scion_getsockfd scion_setsockpolicy
       scion_setsockselector scion_setsockerrhandler scion_selector_default (export var)
       scion_scmp_error_str scion_scmp_error_print scion_scmp_echo_{len,serialize,deserialize,free_members}
       scion_scmp_traceroute_{serialize,deserialize} scion_timestamp_{set_level,get_rx,get_tx} scion_set_hwtimestamping
```

The `libscion.a` of this build must export exactly the same set as `../rsnet/target/release/libscion.so` (without the
Rust-specific parts): compare `nm -g` of the library with the list above when done.

### Callbacks (policies, selectors, SCMP handlers, predicates, comparators)

Inside the library a callback is a small struct with a context pointer and a plain Zig function pointer (no closures, no
generics: small code): `policy.PathPolicy`, `selector.PathSelector`, `scmp.ScmpErrorHandler`,
`path_collection.Predicate`/`Comparator`. They receive the live `*PathCollection` / `*Path` (never copies), because the C
callbacks call `scion_path_collection_*` on them. The C structs are `capi/types.zig` `ScionPolicy`, ... The `capi` file
of the module offers `adapt(*const ScionX) X` that copies the function and the context of the C struct into the Zig struct
and uses a `callconv(.auto)` wrapper function that calls the C function pointer (the policy is applied when the socket
connects, the selector at every send, the handler when an SCMP error arrives). The built-in policies are `policy.zig`
constants; `scion_policy_*` are `export const` structs whose C-callconv functions apply them.

### C layout of the path metadata

`PathMetadata` (Zig types, owned slices) is built by `PathMetadata.collect`. `scion_path_get_metadata` returns a pointer
to the C layout (`types.ScionPathMetadata`): `capi/path.zig` builds it lazily the first time, in one block allocated with
`sys.cMalloc` (or a few), and stores it in `Path.capi_cache` with `Path.capi_cache_free`, so that the pointer stays valid
until the path is freed or reversed (`Path.reverse` drops metadata and cache). The lengths of the arrays are documented in
`include/scion/scion_path.h` and in `path_metadata.zig`: unset latencies are `{tv_sec = 0, tv_usec = -1}`, unset
bandwidths and internal hops 0, unset geo `{NaN, NaN, NULL}`.

### Text, parsing and formatting

C strings arrive as `[*:0]const u8`; use `std.mem.span`. Formatting goes through `std.Io.Writer` (`{f}` calls the
`format(self, w)` method of `Ia`, `Ip`, `SocketAddr`; `Ia.str` writes to a fixed buffer). Printing to the terminal uses
`sys.print` (stdio of the C library: the output of the library and of the C programs stays in order; the Zig programs
print with `zsnet.print`, which goes through it as well). IP address
parsing is our own (`Ip.parse`): `std.Io.net` is not used.

### Tests

* A module's tests are `test` blocks at the bottom of its file, or in `<module>_tests.zig` imported from the module
  (`test { _ = @import("x_tests.zig"); }`) when they are long. Add new modules to `src/tests.zig` (the list that
  `check` also uses).
* The working directory of `zig build test` is `tests/testdata`: open topology files by their names
  (`sys.readFile("core_as.json")`). The files are the ones of csnet's `tests/unit/control_plane/testdata`.
* Tests that need the network use the loopback only (as rsnet's tests do: a fake control service for gRPC, a fake
  border router for sockets, a fake DNS for the bootstrapper); they must not need a SCION network, root, or the internet.
* The tests run in Debug mode on the host (`zig build test`); the library itself is built for the C programs.
* Every `export fn` of the C API gets a test in the `capi` file or in the module test that calls it the way a C program
  would (null handling, error codes).

### ESP32

`esp32/` is the project of csnet's example with the Zig library: `esp32/components/scion/zig.cmake` runs `zig build
-Dtarget=<riscv32|xtensa>-freestanding -Dcpu=<chip>` and links the result as a prebuilt library with `REQUIRES esp_libc
lwip vfs`. The firmware itself is Zig on the Zig API (`esp32/main/main.zig`, csnet's `main.c`): the project sets the
build property `SCION_ZIG_APP`, and the component builds `libscion.a` with `-Dapp=esp32/main/main.zig
-Dsdkconfig=<sdkconfig.zig>` (build.zig `appModule`: the program with the imports `zsnet`, `sdkconfig`, the project's
CONFIG_ values written by `sdkconfig_zig.cmake`, and `simple_quic_client`, the example's QUIC client) instead of the C
API. `esp32/main/idf.zig` declares the IDF functions it calls; `esp32/main/idf_shim.c` holds the calls that need C
(initializer macros, bit-field structs of led_strip). For Xtensa, build.zig (`xtensaLibrary`) compiles the library and compiler-rt from their LLVM IR with
`private` changed into `internal` (`tools/xtensa_ir.zig`), around a bug of the fork's Xtensa backend, see
esp32/README.md. What the library calls from the IDF is declared in `src/sys/espidf.zig` (the unresolved symbols of the Rust library
and of this one are the same set: `lwip_*`, `close`, `poll`, `fcntl`, `ioctl`, `open`, `read`, `write`, `clock_gettime`,
`usleep`, `localtime_r`, `__errno`, `malloc`, `realloc`, `free`, `printf`). No threads, no `std.Thread`, no blocking calls
without a timeout (use `sys.pollFds`), no files except through `sys.readFile`/`sys.writeFile` (SPIFFS). The gRPC call to the
control service must work with the stack of the main task of the example (~16 KB with `sdkconfig.defaults`: allocate big
buffers with `gpa`, not on the stack) and with a few KB of heap: do not buffer whole HTTP/2 flow-control windows (announce
small windows).

## Sync with csnet ed865b6 (zero-allocation data plane, PKI, path cache, QUIC, benchmarks)

```
src/data_plane/packet.zig, udp.zig      only the headers are (de)serialized; the path and the payload point into the
                                        buffers (no copies), like csnet's packet.c/udp.c
src/data_plane/socket.zig               sendMsgV: the header, the path, the UDP header and the buffers of the caller are
                                        the iovecs of one sendmsg; recvMsg: the headers go into a 1232 byte head buffer
                                        on the stack and the data continues in the buffers of the caller, then it is
                                        moved into place (truncation with MSG_TRUNC, SCION_IOV_MAX, skipping ignored
                                        packets when peeking, the source IA of a connected socket is checked)
src/data_plane/path.zig                 Path.initReceiving/setRaw (scion_path_create: a receive path that reuses its
                                        buffer), reverse and router alert in place on the raw bytes
src/data_plane/path_cache.zig           the paths of unconnected destinations (8 entries, LRU), cleared by setPolicy
src/control_plane/pki/{der,cert,cert_chain,trc}.zig   DER, X.509, CMS: csnet's pki/*.c without mbedTLS; ECDSA with
                                        one verifier per curve (P-256, P-384) for every hash (small code)
src/control_plane/network_trcs.zig      the TRCs of a network (TrcStore, reference counted and shared by the sockets of
                                        the network), loading, chain verification, fetching chains and TRC updates
src/control_plane/segment.zig           verification of the AS entries of the segments when the network has TRCs
src/quic/{crypto,tls,ranges,conn}.zig  the QUIC client: initial secrets and packet protection, TLS 1.3 client,
                                        range sets, the transport (packets, ACKs, recovery, flow control, the stream)
src/quic/connection.zig                 the Zig API of the client (`Connection`: a `Conn` on a SCION `Socket`)
src/quic/root.zig                       the C API scion_quic_* on top of `connection.zig`
src/quic/quic_tests.zig, src/quic_tests.zig  `zig build test-quic`: the QUIC client (its C API, and its Zig API) against
                                        csnet's QUIC test server (tests/quic, C with ngtcp2/picotls/mbedTLS, built by
                                        CMake)
benchmarks/                             csnet's bench_socket.cc against the Zig library
```

`zig build -Dquic` compiles `src/quic/root.zig` into `libscion.a` (config option `quic`); without it, the library has
no QUIC code. The QUIC connection (`src/quic/connection.zig`) uses the SCION socket through its Zig API (csnet's
`quic.c` uses the C socket API); the C API of `src/quic/root.zig` wraps the connection.

## Sync with csnet 0c3d185 (checksums)

```
src/data_plane/checksum.zig             the checksum of UDP and SCMP messages over the pseudo-header, with four sums
                                        that count their carries (csnet compiles its loop with -O3, here it has the
                                        optimization mode of the library)
src/data_plane/socket.zig               sets the checksum when sending (the SCMP header is sent from a copy) and ignores
                                        received messages with a wrong checksum and packets for another AS
src/data_plane/packet.zig               deserialize rejects a header version other than 0
```

## The APIs of the control plane

```
src/control_plane/control_plane.zig     ControlPlane: the requests of a network (segments, chains, TRCs), which the
                                        topology makes with an API of the control plane (csnet: control_plane.h)
src/control_plane/control_service/      the control service: control_service.zig (gRPC requests, split of the
                                        segment lookup, core check), topology_file.zig (topology.json)
src/control_plane/segment.zig           the segments of a response: conversion and verification against the TRCs
src/control_plane/endhost_api/          the endhost API: connectrpc.zig (unary ConnectRPC over HTTP/1.1 on a blocking
                                        socket with timeouts, URLs, host lookup), endhost_api.zig (the requests),
                                        topology_api.zig (Topology.fromEndhostApi), proto.zig (its messages),
                                        mock_server.zig (the mock endhost API of the tests, forked)
src/control_plane/endhost_api/tls.zig   https: std.crypto.tls.Client on the socket of a call (a std.Io.Reader/Writer on
                                        it, with its timeouts), the CA bundle of a PEM file or of the system; on the
                                        ESP32 mbedTLS of ESP-IDF through esp32/components/scion_tls (sys.idf_tls)
src/control_plane/endhost_api/mock_tls.zig
                                        the TLS 1.3 server of the mock endhost API (tests only)
src/sys.zig                             lookupHost (getaddrinfo of the C library, lwip_getaddrinfo on the ESP32)
```

Ported from csnet 0c3d185..5687d50, except 2322b41 (the QUIC tests drop the picotls patch), which is not ported yet. A
`Topology` has `control_plane: *const ControlPlane`; only the function that creates it (`Topology.fromFile`,
`Topology.fromEndhostApi`) refers to the API, so a program contains only the APIs that it uses (the ESP32 firmware with
`CONFIG_CSNET_ENDHOST_API` has no gRPC and no file access). The gRPC stack (`grpc`, `http2`, `hpack`, `huffman`,
`inflate`) stays in `src/control_plane/` (csnet moved its HTTP/2 client into `control_service/`). The unit tests print
to the standard error (sys/posix.zig `putStdout`): their standard output is the pipe of the test runner.

## The Zig API

`src/root.zig` is the root of two things: the static library `libscion.a` (its `comptime` block references the
`src/capi/*.zig` files, whose `export fn`s are the C API) and the module `zsnet` that `build.zig` exports, the Zig API.
The build option `capi` (`config.capi`, default true) decides whether the C API is referenced: the module `zsnet` is
built with `capi = false`, so Zig programs do not get the exported C symbols. The Zig API is a list of `pub const`
aliases of the library's own types and functions (`Topology`, `Network`, `Socket`, `Path`, `PathCollection`, the
policies, selectors and SCMP handlers, `timestamp`, `quic.Connection`, `Error`, ...) plus a few helpers (`fetchPaths`,
`print`); a type's methods are its API. Additions for Zig programs (kept small, with tests): `Socket.open`/`send`/
`sendTo`/`recv`/`recvFrom`/`getOption`/`setOption`/`setDebug`, `Path.format` and `PathCollection.format` (the text of
`scion_path_print`/`scion_path_collection_print`, which use them), `Network.loadTrcs`, `timestamp.RxControlBuffer`,
`quic.Connection`, `monotonicMs` (the library's clock, for programs on the ESP32, where `std.Io` has no clock).
`tests.zig` references every declaration of `root.zig`, so `zig build check` compiles the Zig API for
every platform (`bootstrap` is `void` on the ESP32).

The examples (`examples/*.zig`) import `zsnet` and nothing else of the library (no `capi`, no `sys`): they are what a
user of the Zig API writes. `zig build examples` installs them as `<name>_example` (and `simple_quic_client` with
`-Dquic`) with the topology file they read.

## Work packages

All of them: keep `zig build test` and `zig build check` green, port the tests listed above, read the C source and the
Rust source, report deviations. Never edit another owner's file except for a small additive fix that you report.

**FOUND**: `ia.zig` (`parse`), `addr.zig`, `util/sockaddr.zig`, `common/hop_field.zig`, `info_field.zig`,
`path_collection.zig` (merge sort with the exact tie order of csnet's `scion_list_sort`: see rsnet), `data_plane/path.zig`
(header (de)serialization, reverse, router alert, `isSame`, `clone`), `data_plane/packet.zig`, `capi/util.zig`. Also the
cross-check of the foundation types with the pinned signatures the others call (change nothing they depend on).

**NET**: `topology.zig` (JSON parsing by hand or a small own parser: csnet uses jsmn, `std.json` is too large; same
validation and error codes as rsnet), `segment.zig`, `path_fetch.zig` (calls `graph.buildPaths` of PATHS and
`PathCollection.fromPaths`), the gRPC stack (`http2`, `hpack`, `huffman`, `protobuf`, `proto`, `grpc`, `inflate`): one
connection per call, TCP through `sys` with `connect` and `poll` timeouts (5 s), cleartext HTTP/2 with prior knowledge,
HPACK with literals only in the encoder and a complete decoder (including Huffman: the table is in
`~/.cargo/registry/src/*/h2-*/src/hpack/huffman/table.rs` and in nghttp2), gRPC framing, gzip for compressed messages;
`dns`, `http1`, `bootstrapper`; `capi/{topology,network,bootstrap}.zig`.

**PATHS**: `graph.zig` (the biggest file: the DMG of csnet, shortcuts, peering, `buildPaths`), `policy.zig`,
`path_metadata.zig` (`collect`, `write`, `print`, `clone`: same output text as `scion_path_print_metadata`),
`capi/{path,policy}.zig` including `scion_path_collection_fetch` (calls `path_fetch.fetch` of NET).

**SOCKET**: `udp.zig`, `scmp.zig`, `selector.zig`, `underlay.zig`, `timestamp.zig`, `socket.zig`,
`capi/{selector,scmp,socket,timestamp}.zig`. SCMP functions are written against `Path`/`PathCollection` (FOUND);
`scmp.markDown` and `pathIsAffected` replace the Rust methods `PathCollection::mark_down` and
`Path::is_affected_by_scmp_error`.

## Zig 0.17 notes (things that bit during the design phase; read `lib/std` for anything else)

* `std.Build`: `b.addLibrary(.{ .name, .linkage = .static, .root_module })`, `b.createModule(.{ .root_source_file, .target,
  .optimize, .link_libc, .single_threaded, .strip, .pic, .unwind_tables, .omit_frame_pointer })`, `b.addTest(.{ .root_module,
  .filters })`. Optimize modes are `.debug`, `.safe`, `.fast`, `.small` (the old `ReleaseSmall` names are deprecated aliases),
  `b.standardOptimizeOption` cannot take a default other than debug (we have our own `-Doptimize` option). There is no
  `b.pathFromRoot`. `build.zig.zon` needs a valid `.fingerprint` (the compiler prints the right one).
* `@cImport` does not exist: C headers are translated by the build (`b.addTranslateC`, see `build.zig`, module
  `c_headers` in the tests).
* `@typeInfo`: `.@"struct".field_names/field_types/decl_names`, `.error_set.error_names` (optional); use
  `std.meta.fieldNames`, `std.meta.declarations`.
* Array repetition `**` is gone: use `@splat(x)` (`mac: [6]u8 = @splat(0)`). `std.BoundedArray` is gone.
* `std.testing.refAllDecls` does nothing outside tests and is not recursive (`std.testing.refAllDeclsRecursive` is gone):
  `src/tests.zig` has its own `refAll`.
* AstGen reports unknown identifiers in every file that is imported, even in a comptime branch that is not taken; semantic
  errors only where the code is analysed (reference the declaration, or use `zig build check`).
* `std.ArrayList` is unmanaged (pass the allocator to every call), `std.Io.Writer` (`.fixed(buf)`, `.Allocating`), `{f}` for
  types with a `format(self, w: *std.Io.Writer)` method.
* `std.c` types: `msghdr`/`cmsghdr` fields have no prefix (`name`, `iov`, `control`; `len`, `level`, `type`), `timespec` is
  `sec`/`nsec`, `std.c.E` is an enum (`@intFromEnum(std.c.E.AGAIN)`); the constants `AF`, `SOCK`, `SOL`, `MSG`, ... are
  comptime ints. `std.c` functions use `c_uint`/enums in their signatures: `sys/posix.zig` declares its own externs with `c_int`.
* A `panic` handler declared in `root.zig` applies to the library; `no_panic` in release modes removes the stack trace
  code (`std.debug.no_panic`).
* `export fn` accepts pointers to auto layout structs and `extern struct`s by value; `callconv(.c)` is spelled `.c`.
