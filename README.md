# zsnet

A Zig implementation of the [csnet](../csnet) C API for SCION end hosts, for Linux, macOS and the ESP32 (RISC-V and
Xtensa). The public C API (`include/scion/`) is unchanged, the library and its unit tests are Zig, the command line tools
and the end-to-end tests stay C and link against `libscion.a`. The library also has a Zig API, the module `zsnet`
(`src/root.zig`), which the examples (`examples/*.zig`) use. There are no dependencies: HTTP/2,
HPACK, gRPC framing, protobuf, DNS, HTTP/1.1, gzip, the X.509/CMS parsing and the verification of the control-plane PKI
(TRCs, certificate chains, signed AS entries) and the QUIC client of `scion/scion_quic.h` (QUIC v1 and TLS 1.3 on
`std.crypto`) are part of the library. See [DESIGN.md](DESIGN.md) for the structure and
[esp32/README.md](esp32/README.md) for the ESP32.

> **Status:** in sync with csnet 5687d50, except 2322b41 (the QUIC tests drop the picotls patch), which is not ported
> yet. `zig build test` runs 535 tests (2 skipped on Linux), `zig build test-quic` runs the 14 tests of the QUIC client
> against csnet's QUIC test server (ngtcp2 and picotls), `ctest -L unit` passes, the command line tools link against
> the library and the Zig examples build (`zig build examples -Dquic`). Nothing has run against a real SCION network,
> and the firmware has not run on a chip. It builds for the ESP32-C6 and the ESP32-S3; the S3 needs a workaround for a
> bug of the Xtensa backend of the Zig fork, see [esp32/README.md](esp32/README.md).

## Requirements

Zig 0.17 or newer. The Xtensa chips (ESP32, ESP32-S2, ESP32-S3) need
the community Zig fork [kassane/zig-espressif-bootstrap](https://github.com/kassane/zig-espressif-bootstrap), built on Espressif's LLVM (release `0.17.0-xtensa`), which also builds
everything else. No other dependency; the command line tools and the end-to-end tests need a C compiler and CMake 3.22.

## Building

```bash
zig build                  # zig-out/lib/libscion.a, optimized for size
zig build test             # the unit tests
zig build check            # compile everything for Linux, macOS, ESP32-C6 and ESP32-S3
zig build examples         # the examples in zig-out/bin (with -Dquic also the QUIC client)
zig build run-udp          # build and run an example, arguments after --, see examples/README.md
```

Options: `-Doptimize=debug|safe|fast|small` (default `small`), `-Dstrip=false`, `-Dtarget=...` `-Dcpu=...`,
`-Dtest-filter=<text>`, `-Dquic` (the QUIC library in `libscion.a`, and the QUIC example), `-Dapp=<file.zig>
-Dsdkconfig=<file.zig>` (the ESP32 firmware instead of the C API, used by `esp32/components/scion`). With CMake, which also
builds the C command line tools and the end-to-end tests against the Zig library:

```bash
cmake -B build -DBUILD_TESTS=ON -DZIG_EXECUTABLE=/path/to/zig
cmake --build build
ctest --test-dir build -L unit
```

`CMAKE_BUILD_TYPE` maps to the optimization mode (`Debug` debug, `RelWithDebInfo` safe, `Release` fast, otherwise small).

- `-DBUILD_QUIC=ON`: the QUIC library (target `scion_quic`, compiled into `libscion.a`). With `BUILD_TESTS`, `ctest -L unit` also runs the QUIC tests (`zig build test-quic`) against csnet's QUIC
  test server, which `tests/quic` builds from csnet's sources with ngtcp2 v1.12.0, picotls and mbedTLS 4.1.0 (fetched;
  `-DQUIC_TEST_MBEDTLS_DIR=<dir>` and `-DFETCHCONTENT_SOURCE_DIR_{NGTCP2,PICOTLS}_SRC=<dir>` reuse a csnet build).
  These are test-only dependencies.
- `-DBUILD_BENCHMARKS=ON`: `benchmarks/bench_socket.cc` of csnet (Google Benchmark 1.9.1, needs a C++ compiler;
  `-DGOOGLE_BENCHMARK_DIR=<dir>` reuses an installation), against the Zig library. Use `-DCMAKE_BUILD_TYPE=Release`
  (the library is then built with `-Doptimize=fast`):

  ```bash
  cmake -B build-bench -DCMAKE_BUILD_TYPE=Release -DBUILD_BENCHMARKS=ON -DBUILD_CMD=OFF
  cmake --build build-bench --target benchmarks
  build-bench/benchmarks/benchmarks
  ```

## The API of the Control Plane

The function that creates the topology of the local AS chooses the API of the control plane that the library uses:

- `scion_topology_from_file()` (`Topology.fromFile`) uses the control service of the AS, with a topology file of the AS
  that `scion_bootstrap()` can fetch.
- `scion_topology_from_endhost_api()` (`Topology.fromEndhostApi`) uses the
  [SCION endhost API](https://docs.scion.org/en/latest/dev/design/endhost-api.html), which tells the library the
  routers of the AS, with its URL, `https://<host>[:<port>][/<prefix>]` or `http://<host>[:<port>][/<prefix>]`. Over
  https, the library verifies the certificate of the endhost API with the CA certificates of the system
  (`SSL_CERT_FILE`, or the CA bundle of the system; the certificate bundle of ESP-IDF on the ESP32), or with those of a
  PEM file with `scion_topology_from_endhost_api_with_ca()` (`Topology.fromEndhostApiWithCa`). Plain http does not
  authenticate the endhost API, which must then be reached over a trusted network, such as the loopback interface of
  the host.

Only these functions refer to the code of their API, so a program contains only the APIs that it uses: one with only
the topology file does not contain the endhost API and its TLS.

## Differences to csnet

- The PKI supports ECDSA on P-256 and P-384 with SHA-256/384/512 (`std.crypto`); csnet (mbedTLS) also has P-521.
  A certificate is parsed and its chain verified by zsnet's own code, with the checks of mbedTLS that csnet relies on
  (names compared byte for byte, unknown critical extensions rejected).
- The library is single threaded (as before), so the TRCs of a network have no lock; a socket shares the TRCs of the
  network it was created with. It has no global state and `std.crypto` needs no initialization, so threads that each
  use their own network can load TRCs and verify at the same time (the test of csnet 6c7d607, whose fix of mbedTLS's
  threading does not apply).
- The QUIC client is zsnet's own (`src/quic`), csnet uses ngtcp2 with picotls or quictls. It supports
  TLS_AES_128_GCM_SHA256 with X25519 (no HelloRetryRequest), server certificates with ECDSA P-256/P-384 keys (no RSA),
  no Retry, version negotiation, key update, connection migration or 0-RTT; ACKs are sent right away, congestion
  control is NewReno. With `ca_pem`, the chain, the validity and the name (DNS SANs, else the CN) of the server are
  verified, without it the server is not verified (like csnet's picotls backend).
- `scion_quic` is part of `libscion.a` (`-Dquic`) instead of a separate library, so it shares the cryptography; the
  CMake target `scion_quic` exists as in csnet.
- The endhost API (`scion_topology_from_endhost_api`) connects a blocking socket whose sends and receives time out after
  10 s, and looks up names with `getaddrinfo` of the C library (`lwip_getaddrinfo` on the ESP32), like csnet; a numeric
  host is parsed by `getaddrinfo` too.
- https to the endhost API uses `std.crypto.tls.Client` on Linux and macOS (csnet: mbedTLS): TLS 1.3, and TLS 1.2 with
  RSA certificates only (std offers only the ECDHE_RSA suites of TLS 1.2, mbedTLS also ECDHE_ECDSA), TLS 1.3 with ECDSA,
  RSA or Ed25519 certificates; host names and IP addresses are checked against the SAN. The client expects the
  change_cipher_spec of the TLS 1.3 middlebox compatibility mode, which common servers send; a TLS 1.3 server without it
  fails the handshake. Certificates of a CA file that it cannot parse are left out, expired ones are not trust anchors.
  On the ESP32, the library calls the mbedTLS of ESP-IDF with its certificate bundle, like csnet, through
  `esp32/components/scion_tls`.
- The examples are Zig programs on the Zig API (csnet's are C programs on the C API), with the same arguments and
  output (where a message names a function, it is the Zig one); `zig build examples` builds them instead of CMake.
- The ESP32 firmware (`esp32/main`) is a Zig program on the Zig API as well, compiled with the library for the chip
  (`-Dapp`, see [esp32/README.md](esp32/README.md)); csnet's is C on the C API.

## Zig API

`build.zig` exports the module `zsnet` (`src/root.zig` without the C API): a Zig program or package imports it and links
the C library (the library allocates with `malloc` and prints with its stdio). The API is the one of the library's own
modules: `Topology`, `Network`, `Socket` (`open`, `bind`, `connect`, `send`, `sendTo`, `recv`, `recvFrom`, `sendMsgV`,
`recvMsg`, options, policies, selectors, SCMP error handlers), `Path` and `PathCollection` (`fetchPaths`, formatted with
`{f}`), `Ia`, `Ip`, `SocketAddr`, `policy`, `timestamp`, `bootstrap`, `quic.Connection`, `Error` with the codes and
messages of the C API (`errorCode`, `errorMessage`), and `print`, which prints with the stdio of the C library so that
the output stays in order with the library's own (debug) output. The examples show how they are used:

```zig
const zsnet = @import("zsnet");

const topology = try zsnet.Topology.fromFile("topology.json");
defer topology.release();
var network = zsnet.Network.init(topology);
defer network.deinit();
const socket = try zsnet.Socket.open(.inet, .udp, &network);
defer socket.destroy();
try socket.connect(.{ .ip = zsnet.Ip.parse("fd00:f00d:cafe::7f00:55").?, .port = 31000 }, try zsnet.Ia.parse("2-ff00:0:222"));
_ = try socket.send("Hello, Scion!");
var buf: [200]u8 = undefined;
const n = try socket.recv(&buf);
```

The examples need a running SCION network, see the [csnet README](../csnet/README.md) and `examples/README.md`.
