// Copyright 2024 ETH Zurich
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

//! The ESP32 firmware (csnet's esp32/main/main.c on the Zig API): connects to the Wi-Fi (or Ethernet) of
//! protocol_examples_common, mounts the SPIFFS partition with the topology and runs the UDP example against
//! scripts/run-testserver.sh, or with CONFIG_CSNET_QUIC the QUIC client of examples/simple_quic_client.zig against
//! scripts/run-quic-server.sh. The LED shows the state: blue while it runs, green when the example succeeded, red when
//! it failed.
//!
//! The component scion compiles this file with the library for the chip (`zig build -Dapp`, see
//! components/scion/CMakeLists.txt); the ESP-IDF functions are declared in idf.zig.

const std = @import("std");
const zsnet = @import("zsnet");
const idf = @import("idf.zig");
const check = idf.check;

pub const panic = zsnet.panic;

const BLINK_GPIO = 48;
const TOPOLOGY_PATH = "/spiffs/topology.json";
// The example creates its topology with the endhost API if the csnet example menu enables it
// (CONFIG_CSNET_ENDHOST_API), or else from the topology file. Only the call that is made is compiled, so the firmware
// contains only one API of the control plane.
const USE_ENDHOST_API = idf.enabled("CSNET_ENDHOST_API");
const ENDHOST_API_URL = idf.string("CSNET_ENDHOST_API_URL");

var led_strip: idf.led_strip_handle_t = undefined;

fn configureLed() void {
    // LED strip initialization with the GPIO and pixels number (at least one LED on board)
    check(idf.shim_led_strip_new(BLINK_GPIO, 1, &led_strip), "led_strip_new_rmt_device(&strip_config, &rmt_config, &led_strip)", @src());
    // Set all LED off to clear all pixels
    _ = idf.led_strip_clear(led_strip);
}

fn setLed(red: u32, green: u32, blue: u32) void {
    _ = idf.led_strip_set_pixel(led_strip, 0, red, green, blue);
    _ = idf.led_strip_refresh(led_strip);
}

/// The IPv4 address of the station interface of protocol_examples_common.
fn localIp() zsnet.Ip {
    const netif = idf.get_example_netif_from_desc(idf.EXAMPLE_NETIF_DESC_STA) orelse {
        check(idf.ESP_FAIL, "netif == NULL ? ESP_FAIL : ESP_OK", @src());
        return .{ .v4 = @splat(0) };
    };
    var ip_info: idf.esp_netif_ip_info_t = std.mem.zeroes(idf.esp_netif_ip_info_t);
    check(idf.esp_netif_get_ip_info(netif, &ip_info), "esp_netif_get_ip_info(netif, &ip_info)", @src());
    // in network byte order: the bytes in memory are the address
    return .{ .v4 = std.mem.toBytes(ip_info.ip.addr) };
}

fn selectPath(_: ?*anyopaque, path: *zsnet.Path) bool {
    const metadata = path.metadata orelse return false;
    return path.numHops() == 8 and metadata.mtu == 1400;
}

/// QUIC client example (examples/simple_quic_client.zig) against scripts/run-quic-server.sh.
fn quicExampleTask(_: ?*anyopaque) callconv(.c) void {
    const quic_client = @import("simple_quic_client");
    const ok = if (quic_client.simpleQuicClient(.{
        .topology_path = TOPOLOGY_PATH,
        .local_addr = .{ .ip = localIp(), .port = 0 },
        .debug = idf.enabled("CSNET_QUIC_DEBUG"),
    })) true else |_| false;
    zsnet.print("QUIC example {s}, minimum free heap: {d} bytes\n", .{ if (ok) "succeeded" else "failed", idf.esp_get_minimum_free_heap_size() });
    if (ok) setLed(0, 1, 0) else setLed(1, 0, 0);
    idf.vTaskDelete(null);
}

/// The UDP example: path lookup, then a packet over the path of the socket and one over a path that it chooses.
fn exampleTask(_: ?*anyopaque) callconv(.c) void {
    udpExample();
    idf.vTaskDelete(null);
}

fn udpExample() void {
    const local_ip = localIp();

    const topology_result = if (USE_ENDHOST_API)
        zsnet.Topology.fromEndhostApi(ENDHOST_API_URL, null)
    else
        zsnet.Topology.fromFile(TOPOLOGY_PATH);
    const topology = topology_result catch |err| {
        zsnet.print("ERROR: Topology init failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return;
    };
    defer topology.release();

    var network = zsnet.Network.init(topology);
    defer network.deinit();

    const dst_addr: zsnet.SocketAddr = .{ .ip = zsnet.Ip.parse("fd00:f00d:cafe::7f00:55").?, .port = 31000 };
    const dst_ia = zsnet.Ia.parse("2-ff00:0:222") catch unreachable;

    const socket = zsnet.Socket.open(.inet, .udp, &network) catch |err| {
        zsnet.print("ERROR: Socket setup failed with error code: {d}\n", .{zsnet.errorCode(err)});
        setLed(1, 0, 0);
        return;
    };
    defer socket.destroy();

    socket.setDebug(true);

    const timeout: idf.timeval = .{ .sec = 1, .usec = 0 };
    socket.setOption(idf.SOL_SOCKET, idf.SO_RCVTIMEO, timeout) catch |err| {
        zsnet.print("ERROR: Setting SO_RCVTIMEO failed: {d}\n", .{zsnet.errorCode(err)});
        return;
    };

    socket.bind(.{ .ip = local_ip, .port = 0 }) catch |err| {
        zsnet.print("ERROR: Socket bind failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return;
    };

    socket.connect(dst_addr, dst_ia) catch |err| {
        zsnet.print("ERROR: Socket connect failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return;
    };

    _ = socket.localAddr() catch |err| {
        zsnet.print("ERROR: Socket getname failed with error code: {d}\n", .{zsnet.errorCode(err)});
        return;
    };

    zsnet.print("\n\n", .{});

    // ### Showpaths ###
    var paths = zsnet.fetchPaths(&network, dst_ia, .{ .debug = true }) catch |err| {
        zsnet.print("ERROR: Failed to fetch paths with error code: {d}\n", .{zsnet.errorCode(err)});
        return;
    };
    defer paths.deinit();

    zsnet.print("\nPath lookup from {f} to {f}\n", .{ topology.localIa(), dst_ia });
    zsnet.print("{f}", .{&paths});

    // ### Send and Receive ###
    const tx_buf = "Hello, SCION!";
    const sent = socket.send(tx_buf) catch |err| {
        zsnet.print("ERROR: Send failed with error code: {d}\n", .{zsnet.errorCode(err)});
        setLed(1, 0, 0);
        return;
    };
    zsnet.print("[Sent {d} bytes]: \"{s}\"\n", .{ sent, tx_buf });

    idf.vTaskDelay(idf.msToTicks(200));

    var rx_buf: [200]u8 = undefined;
    _ = socket.recv(rx_buf[0 .. rx_buf.len - 1]) catch |err| {
        zsnet.print("ERROR: Receive failed with error code: {d}\n", .{zsnet.errorCode(err)});
        setLed(1, 0, 0);
        return;
    };

    // ### Set Path (and resent UDP) ###
    const path = paths.find(.{ .func = selectPath }) orelse {
        zsnet.print("ERROR: Failed to find path meeting criteria\n", .{});
        return;
    };

    // Send and receive
    const tx_buf2 = "Hello, Scion! (using sendto with a specific path)";
    zsnet.print("\nUsing Path:\n{f}", .{path});
    const sent2 = socket.sendTo(tx_buf2, dst_addr, dst_ia, path) catch |err| {
        zsnet.print("ERROR: Send failed with error code: {d}\n", .{zsnet.errorCode(err)});
        setLed(1, 0, 0);
        return;
    };
    zsnet.print("[Sent {d} bytes]: \"{s}\"\n", .{ sent2, tx_buf2 });

    idf.vTaskDelay(idf.msToTicks(200));

    _ = socket.recv(rx_buf[0 .. rx_buf.len - 1]) catch |err| {
        zsnet.print("ERROR: Receive failed with error code: {d}\n", .{zsnet.errorCode(err)});
        setLed(1, 0, 0);
        return;
    };

    zsnet.print("Done.\n", .{});
    setLed(0, 1, 0);
}

export fn app_main() void {
    check(idf.nvs_flash_init(), "nvs_flash_init()", @src());
    check(idf.esp_netif_init(), "esp_netif_init()", @src());
    check(idf.esp_event_loop_create_default(), "esp_event_loop_create_default()", @src());

    configureLed();
    setLed(0, 0, 1);

    // This helper function configures Wi-Fi or Ethernet, as selected in menuconfig. See "Establishing Wi-Fi or
    // Ethernet Connection" section in examples/protocols/README.md for more information about this function.
    check(idf.example_connect(), "example_connect()", @src());

    // mount SPIFFS partition
    const spiffs_conf: idf.esp_vfs_spiffs_conf_t = .{
        .base_path = "/spiffs",
        .partition_label = null,
        .max_files = 1,
        .format_if_mount_failed = false,
    };
    check(idf.esp_vfs_spiffs_register(&spiffs_conf), "esp_vfs_spiffs_register(&spiffs_conf)", @src());

    if (comptime idf.enabled("CSNET_QUIC")) {
        // The validity of certificates and SCION paths depends on the time
        const rc = idf.shim_sntp_sync("pool.ntp.org", 15000);
        if (rc != idf.ESP_OK and rc != idf.ESP_ERR_NOT_SUPPORTED) zsnet.print("WARNING: time not synchronized\n", .{});
        _ = idf.xTaskCreate(&quicExampleTask, "quic_example_task", 1024 * 32, null, 5, null);
    } else {
        _ = idf.xTaskCreate(&exampleTask, "example_task", 1024 * 32, null, 5, null);
    }
}
