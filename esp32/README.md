# Running the Example on ESP32

The firmware is csnet's ESP32 example written in Zig on the Zig API (the module `zsnet`): `main/main.zig` does what
csnet's `main/main.c` does (NVS, network interface and event loop, `example_connect` of protocol_examples_common,
SPIFFS with the topology, the LED of the board, SNTP for QUIC, then the UDP example or the QUIC client in a task). The
component `components/scion` compiles it together with the library for the chip with `zig build`
(`components/scion/zig.cmake`) and links it into the firmware. The setup of the network, the topology, the firewall and
the Wi-Fi is the one of the [csnet ESP32 example](https://github.com/scionproto-contrib/csnet/blob/main/esp32/README.md).

Other ESP-IDF projects can use the library by adding `components` to `EXTRA_COMPONENT_DIRS`, like csnet's components:
from C, with the C API (`include/scion`), or from Zig like this project (see below).

## Requirements

- The [ESP-IDF toolchain](https://docs.espressif.com/projects/esp-idf/en/stable/esp32/get-started/linux-macos-setup.html)
  (tested with v6.1).
- Zig 0.17 or newer. The releases of Zig have no Xtensa backend, so the chips with an Xtensa core (ESP32, ESP32-S2,
  ESP32-S3) need the community fork [kassane/zig-espressif-bootstrap](https://github.com/kassane/zig-espressif-bootstrap), with Espressif's LLVM (release `0.17.0-xtensa`, a
  full Zig with the Xtensa and RISC-V backends). The chips with a RISC-V core (ESP32-C2, C3, C5, C6, H2, P4) work with
  both. Zig is found in the `PATH`, or pass `-DZIG_EXECUTABLE=/path/to/zig` to `idf.py`.

## Building

```bash
idf.py set-target esp32c6   # or esp32s3, ...
idf.py build
```

The library is built for the Zig target and CPU model that belong to the chip (`riscv32-freestanding` with
`-Dcpu=esp32c6`, `xtensa-freestanding` with `-Dcpu=esp32s3`, ...), see `components/scion/zig.cmake`. The same command works
outside of the IDF: `zig build -Dtarget=riscv32-freestanding -Dcpu=esp32c6`. Flashing and monitoring work as described
in the csnet README.

## The API of the Control Plane

The example uses the control service with the topology file of the SPIFFS partition. To use the endhost API instead,
enable it in `idf.py menuconfig` under csnet example (`CONFIG_CSNET_ENDHOST_API`) and set its URL
(`CONFIG_CSNET_ENDHOST_API_URL`, `https://` or `http://<host>[:<port>][/<prefix>]`). The
firmware then contains only the endhost API. An https URL verifies the endhost API with the certificate bundle of
ESP-IDF (`CONFIG_MBEDTLS_CERTIFICATE_BUNDLE`, set in `sdkconfig.defaults`), with the mbedTLS of ESP-IDF that the
component `components/scion_tls` calls for the Zig library. The QUIC example reads the topology file.

## The Zig Firmware

`CMakeLists.txt` sets the build property `SCION_ZIG_APP` to `main/main.zig`. The component `scion` then builds
`libscion.a` with `zig build -Dapp=main/main.zig -Dsdkconfig=<build>/esp-idf/scion/sdkconfig.zig` instead of the C API:
one compilation of the program and the Zig API, for the chip and, on Xtensa, through the same LLVM IR workaround as the
library (see below). The program exports `app_main`; it imports

- `zsnet`, the Zig API,
- `sdkconfig`, the configuration of the project (`components/scion/sdkconfig_zig.cmake` writes every `CONFIG_<NAME>`
  of the build's `sdkconfig.json` as `pub const <NAME>`: what `sdkconfig.h` is for C), and
- `simple_quic_client`, the QUIC client of `examples/simple_quic_client.zig`, which the firmware runs with
  `CONFIG_CSNET_QUIC`.

Zig sees no headers of the IDF: `main/idf.zig` declares the functions of the IDF that the firmware calls, with the
types of the ESP-IDF v6.1 headers (the same on RISC-V and Xtensa). The calls whose arguments are built by C macros or
are structs with bit-fields are in the small C file `main/idf_shim.c`, which the IDF's compiler builds from the headers:
the LED strip (the config structs of `led_strip` have bit-fields and differ between its versions 2.x and 3.x) and SNTP
(`ESP_NETIF_SNTP_DEFAULT_CONFIG`, whose struct depends on `CONFIG_LWIP_SNTP_MAX_SERVERS`). The values of macros that
depend on the configuration come from `sdkconfig` (`pdMS_TO_TICKS` from `CONFIG_FREERTOS_HZ`, `tskNO_AFFINITY`,
the variants of `ESP_ERROR_CHECK`). The component `main` holds the shim and the dependencies (`led_strip`,
`protocol_examples_common`, ...); `libscion.a` is linked before it.

## Running the QUIC Example

As in csnet: enable `SCION QUIC` → `Build the QUIC library (scion_quic) and run the QUIC client example` in
`idf.py menuconfig` (`CONFIG_CSNET_QUIC`), and the firmware synchronizes the clock with SNTP and runs the QUIC client of
`examples/simple_quic_client.zig` (`zsnet.quic.Connection`) against `scripts/run-quic-server.sh`;
`CONFIG_CSNET_QUIC_DEBUG` prints its packet log. The QUIC client is zsnet's own Zig code: nothing is downloaded and
mbedTLS is not used (the cryptography is `std.crypto` in software, without the accelerators of the chip).

## Differences to csnet

- The library has no bootstrapper (DNS and HTTP are not available), like the C library on the ESP32. Use a topology
  file, as the example does.
- The timestamps are always taken in user space, like on every platform except Linux.
- Zig sees the ESP-IDF as a `freestanding` target without a C library: `src/sys/espidf.zig` declares the functions of
  newlib and lwIP that the library calls and the values of their constants and structs, and the IDF resolves them when
  it links the firmware.

## Status

The firmware builds and links with ESP-IDF v6.1 and the Zig fork 0.17.0-xtensa. Neither has been run on a chip.

| Firmware (`embedded-scion.bin`) | Example | With `CONFIG_CSNET_QUIC` (QUIC example) |
|---|---:|---:|
| ESP32-C6 (RISC-V) | 1,279,184 bytes | 1,371,168 bytes |
| ESP32-S3 (Xtensa) | 1,247,088 bytes | 1,346,944 bytes |

The library grew by about 190 KB on the C6 with the control-plane PKI of csnet ed865b6 (P-256, P-384 and SHA-2 of
`std.crypto`, in software); the QUIC client adds about 90 KB. The Zig firmware is 4 to 41 KB smaller than the C one on
the C API was (C6: 1,312,720 and 1,412,896 bytes, S3: 1,251,040 and 1,361,200 bytes): the C API is not compiled in. `-DSCION_ZIG_OPTIMIZE=debug|safe|fast|small` selects the
optimize mode of the library.

### The Xtensa workaround

The Xtensa backend of the fork has a bug: in the release modes Zig gives the functions that are not exported the
`private` linkage, whose symbols get the `.L` prefix of local labels, but the backend calls them through literal pool
entries that use the name without the prefix (`.literal .LCPI0_0, t.helper2` for the function `.Lt.helper2`). The
object file then references symbols that it does not define, and the firmware does not link. Zig's compiler-rt, which
is always compiled in a release mode, has the same problem, and the libgcc of the 32-bit Xtensa chips has no helpers
for 128-bit integers (`__udivti3`, ...) to fall back on. clang and rustc give such functions the `internal` linkage,
which works.

So for the Xtensa chips `zig build` (build.zig, `xtensaLibrary`) compiles the library (with `-Dapp` the firmware and
the library) and compiler-rt to LLVM IR,
changes `private` into `internal` with `tools/xtensa_ir.zig`, and compiles the IR with the fork's own `zig cc` (the
same LLVM). Of compiler-rt only the helpers for 128-bit integers are kept: its other exports (`memcpy`, `memset`, the
float functions, ...) are weak symbols that would replace the ones of the ESP-IDF (in ROM). Nothing changes for the
RISC-V chips. The workaround can be removed when the fork fixes the backend.
