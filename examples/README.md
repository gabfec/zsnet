## Examples

The examples of csnet as Zig programs on the Zig API of zsnet (the module `zsnet`, `src/root.zig`), for UNIX-like
systems. They behave like csnet's C examples: same arguments, same output. As mentioned in the
[main README](../README.md#requirements), running most of them **requires a running SCION network**. Some examples have
additional requirements documented below.

```bash
zig build examples                 # zig-out/bin/<name>_example and zig-out/topology/topology.json
zig build examples -Dquic          # also zig-out/bin/simple_quic_client
zig build run-udp                  # builds and runs one example in zig-out/bin
zig build run-paths -- <trc-dir>   # with arguments
```

The examples read the topology of the local AS from `../topology/topology.json`, relative to the directory they run in.
`zig build examples` installs it into `zig-out/topology/topology.json`: `topology/topology.json` if it exists, otherwise
`topology/topology.default.json`, like the CMake build does for the tools. Run them in `zig-out/bin`, as
`zig build run-<name>` does. `-Doptimize=debug|safe|fast|small` applies to them as to the library.

The following examples are available:

- `udp.zig`: Shows how to send and receive a UDP packet. Requires a running `scripts/run-testserver.sh`.

- `paths.zig`: Shows how to fetch the available paths to a specific destination in the network. Run it with a directory
  of TRCs, e.g. `network/scion-testnet/topos/default/certs`, to verify the paths.

- `endhost_api.zig`: Shows how to use the
  [SCION endhost API](https://docs.scion.org/en/latest/dev/design/endhost-api.html) of the local AS instead of a
  topology file (`zsnet.Topology.fromEndhostApiWithCa`): fetches the paths to an AS, e.g.
  `endhost_api_example https://endhost.example.org 2-ff00:0:222`, or
  `endhost_api_example --ca ca.pem https://192.0.2.1:8443 2-ff00:0:222` with the CA of a private PKI. Requires an AS
  that offers the endhost API.

- `choose_path.zig`: Shows how to send a packet over a specific path in the network. Requires a running
  `scripts/run-testserver.sh`.

- `server.zig`: Shows how to implement a simple server that receives incoming packets and answers them over the reversed
  path. Run `scripts/run-testclient.sh` to receive a packet.

- `simple_quic_client.zig`: Shows how to use the QUIC client (`zsnet.quic.Connection`; `scion/scion_quic.h` is the C API
  of the same client): sends a message on a QUIC stream and prints the answer. Built with `-Dquic`;
  requires a running `scripts/run-quic-server.sh`. Options: `-t topology.json`, `-c ca.pem` (verify the server),
  `-s server_name`, `-d` (QUIC packet log). The ESP32 firmware (`esp32/main/main.zig`) runs the same client
  (`simpleQuicClient`) with `CONFIG_CSNET_QUIC`.

- `scmp_error.zig`: Shows how to catch and decode SCMP errors when sending packets. Run `scmp_error_example --server`
  (`zig build run-scmp_error -- --server`) in one terminal, which answers every packet with an SCMP error, and then
  `scmp_error_example` in another; both stay in the local AS.

- `policy.zig`: Shows how to use a custom path policy. Requires a running `scripts/run-testserver.sh`.

- `selector.zig`: Shows how to implement a custom path selector that sends each packet over the next path and skips the
  paths that SCMP errors reported as down. Requires a running `scripts/run-testserver.sh`.

- `bootstrapper.zig`: Shows how to use the bootstrapper. Requires you to be in a network where DNS-bootstrapping is
  configured, e.g. in the ETHZ network (via VPN for example).

- `messages.zig`: Shows how to send and receive messages of several buffers. Requires a running
  `scripts/run-testserver.sh`.

- `timestamps.zig`: Shows how to get the timestamps of a sent and a received packet. It sends a packet to itself, so it
  needs no server. Run it with the name of a network interface to try hardware timestamps.

- `features.zig`: Showcases some additional features of the library. Requires a running `scripts/run-testserver.sh`.

The C API (`include/scion/`) is used by the command line tools in `cmd/` and the end-to-end tests in `tests/e2e`.
