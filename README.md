# zsnet

A Zig implementation of the [csnet](../csnet) C API for SCION end hosts, for Linux, macOS and the ESP32 (RISC-V and
Xtensa). The public C API (`include/scion/`) is unchanged, the library and its unit tests are Zig, the examples, the
command line tools and the end-to-end tests stay C and link against `libscion.a`. There are no dependencies: HTTP/2,
HPACK, gRPC framing, protobuf, DNS, HTTP/1.1, gzip, the X.509/CMS parsing and the verification of the control-plane PKI
(TRCs, certificate chains, signed AS entries) and the QUIC client of `scion/scion_quic.h` (QUIC v1 and TLS 1.3 on
`std.crypto`) are part of the library. See [DESIGN.md](DESIGN.md) for the structure and
[esp32/README.md](esp32/README.md) for the ESP32.

> **Status:** in sync with csnet ed865b6. `zig build test` runs 460 tests (2 skipped on Linux), `zig build test-quic`
> runs the 13 tests of the QUIC client against csnet's QUIC test server (ngtcp2 + picotls), `ctest -L unit` passes, and
> the C examples, the command line tools and the QUIC example link against the library. Nothing has run against a real
> SCION network, and the firmware has not run on a chip. It builds for the ESP32-C6 and the ESP32-S3; the S3 needs a
> workaround for a bug of the Xtensa backend of the Zig fork, see [esp32/README.md](esp32/README.md).

## Requirements

Zig 0.17 or newer. The Xtensa chips (ESP32, ESP32-S2, ESP32-S3) need
the community Zig fork [kassane/zig-espressif-bootstrap](https://github.com/kassane/zig-espressif-bootstrap), built on Espressif's LLVM (release `0.17.0-xtensa`), which also builds
everything else. No other dependency; the examples and tools need a C compiler and CMake 3.22.

## Building

```bash
zig build                  # zig-out/lib/libscion.a, optimized for size
zig build test             # the unit tests
zig build check            # compile everything for Linux, macOS, ESP32-C6 and ESP32-S3
```

Options: `-Doptimize=debug|safe|fast|small` (default `small`), `-Dstrip=false`, `-Dtarget=...` `-Dcpu=...`,
`-Dtest-filter=<text>`, `-Dquic` (the QUIC library in `libscion.a`). With CMake, which also builds the C examples and
tools against the Zig library:

```bash
cmake -B build -DBUILD_TESTS=ON -DBUILD_EXAMPLES=ON -DZIG_EXECUTABLE=/path/to/zig
cmake --build build
ctest --test-dir build -L unit
```

`CMAKE_BUILD_TYPE` maps to the optimization mode (`Debug` debug, `RelWithDebInfo` safe, `Release` fast, otherwise small).

- `-DBUILD_QUIC=ON`: the QUIC library (target `scion_quic`, compiled into `libscion.a`) and the `simple_quic_client`
  example. With `BUILD_TESTS`, `ctest -L unit` also runs the QUIC tests (`zig build test-quic`) against csnet's QUIC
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

## Differences to csnet

- The PKI supports ECDSA on P-256 and P-384 with SHA-256/384/512 (`std.crypto`); csnet (mbedTLS) also has P-521.
  A certificate is parsed and its chain verified by zsnet's own code, with the checks of mbedTLS that csnet relies on
  (names compared byte for byte, unknown critical extensions rejected).
- The library is single threaded (as before), so the TRCs of a network have no lock; a socket shares the TRCs of the
  network it was created with.
- The QUIC client is zsnet's own (`src/quic`), csnet uses ngtcp2 with picotls or quictls. It supports
  TLS_AES_128_GCM_SHA256 with X25519 (no HelloRetryRequest), server certificates with ECDSA P-256/P-384 keys (no RSA),
  no Retry, version negotiation, key update, connection migration or 0-RTT; ACKs are sent right away, congestion
  control is NewReno. With `ca_pem`, the chain, the validity and the name (DNS SANs, else the CN) of the server are
  verified, without it the server is not verified (like csnet's picotls backend).
- `scion_quic` is part of `libscion.a` (`-Dquic`) instead of a separate library, so it shares the cryptography; the
  CMake target `scion_quic` exists as in csnet.
The examples need a running SCION network, see the [csnet README](../csnet/README.md) and `examples/README.md`.
