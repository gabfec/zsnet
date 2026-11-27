# Running the Example on ESP32

The example in `main/main.c` is the one of csnet. The library is the Zig library: the component `components/scion`
builds it with `zig build` for the chip (`components/scion/zig.cmake`) and links it into the firmware. Other ESP-IDF
projects can use it by adding `components` to `EXTRA_COMPONENT_DIRS`, like csnet's components. The setup of the network, the topology, the
firewall and the Wi-Fi is the one of the
[csnet ESP32 example](https://github.com/scionproto-contrib/csnet/blob/main/esp32/README.md).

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

## Running the QUIC Example

As in csnet: enable `SCION QUIC` → `Build the QUIC library (scion_quic) and run the QUIC client example` in
`idf.py menuconfig` (`CONFIG_CSNET_QUIC`), and `main.c` runs `examples/simple_quic_client.c` against
`scripts/run-quic-server.sh`. The QUIC library is zsnet's own Zig code: `components/scion` then builds `libscion.a`
with `-Dquic`; nothing is downloaded and mbedTLS is not used (the cryptography is `std.crypto` in software, without the
accelerators of the chip).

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
| ESP32-C6 (RISC-V) | 1,312,720 bytes | 1,412,896 bytes |
| ESP32-S3 (Xtensa) | 1,251,040 bytes | 1,361,200 bytes |

The library grew by about 190 KB on the C6 with the control-plane PKI of csnet ed865b6 (P-256, P-384 and SHA-2 of
`std.crypto`, in software); the QUIC client adds about 90 KB. `-DSCION_ZIG_OPTIMIZE=debug|safe|fast|small` selects the
optimize mode of the library.

### The Xtensa workaround

The Xtensa backend of the fork has a bug: in the release modes Zig gives the functions that are not exported the
`private` linkage, whose symbols get the `.L` prefix of local labels, but the backend calls them through literal pool
entries that use the name without the prefix (`.literal .LCPI0_0, t.helper2` for the function `.Lt.helper2`). The
object file then references symbols that it does not define, and the firmware does not link. Zig's compiler-rt, which
is always compiled in a release mode, has the same problem, and the libgcc of the 32-bit Xtensa chips has no helpers
for 128-bit integers (`__udivti3`, ...) to fall back on. clang and rustc give such functions the `internal` linkage,
which works.

So for the Xtensa chips `zig build` (build.zig, `xtensaLibrary`) compiles the library and compiler-rt to LLVM IR,
changes `private` into `internal` with `tools/xtensa_ir.zig`, and compiles the IR with the fork's own `zig cc` (the
same LLVM). Of compiler-rt only the helpers for 128-bit integers are kept: its other exports (`memcpy`, `memset`, the
float functions, ...) are weak symbols that would replace the ones of the ESP-IDF (in ROM). Nothing changes for the
RISC-V chips. The workaround can be removed when the fork fixes the backend.
