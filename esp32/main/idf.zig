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

//! The ESP-IDF functions that the firmware calls, declared by hand from the headers of ESP-IDF v6.1 (the same on the
//! RISC-V and the Xtensa chips: `int` and pointers are 32 bit on both). The IDF resolves them when it links the firmware.
//! Calls whose arguments are built by C macros or are structs with bit-fields are in `idf_shim.c` (`shim_*`). The
//! values that depend on the configuration come from `sdkconfig`, the module of the project's sdkconfig.

const std = @import("std");
const sdkconfig = @import("sdkconfig");

/// Whether the boolean option CONFIG_<name> is set (options whose dependencies are not met are not in sdkconfig).
pub fn enabled(comptime name: []const u8) bool {
    return @hasDecl(sdkconfig, name) and @field(sdkconfig, name);
}

/// The value of the string option CONFIG_<name>, or "" if it is not set.
pub fn string(comptime name: []const u8) []const u8 {
    return if (@hasDecl(sdkconfig, name)) @field(sdkconfig, name) else "";
}

// ---------------------------------------------------------------------------------------------------------------
// esp_err.h

pub const esp_err_t = c_int;
pub const ESP_OK: esp_err_t = 0;
pub const ESP_FAIL: esp_err_t = -1;
pub const ESP_ERR_NOT_SUPPORTED: esp_err_t = 0x106;

extern fn _esp_error_check_failed(rc: esp_err_t, file: [*:0]const u8, line: c_int, function: [*:0]const u8, expression: [*:0]const u8) noreturn;
extern fn abort() noreturn;

/// ESP_ERROR_CHECK: aborts with a message (the code, its name, the place and the call) if `rc` is not ESP_OK; only
/// aborts with CONFIG_COMPILER_OPTIMIZATION_ASSERTIONS_SILENT and does nothing when the assertions are disabled, like
/// the macro.
pub fn check(rc: esp_err_t, comptime expression: [:0]const u8, comptime src: std.builtin.SourceLocation) void {
    if (rc == ESP_OK or comptime enabled("COMPILER_OPTIMIZATION_ASSERTIONS_DISABLE")) return;
    if (comptime enabled("COMPILER_OPTIMIZATION_ASSERTIONS_SILENT")) abort();
    _esp_error_check_failed(rc, src.file, @intCast(src.line), src.fn_name, expression);
}

// ---------------------------------------------------------------------------------------------------------------
// nvs_flash.h, esp_event.h, esp_system.h

pub extern fn nvs_flash_init() esp_err_t;
pub extern fn esp_event_loop_create_default() esp_err_t;
pub extern fn esp_get_minimum_free_heap_size() u32;

// ---------------------------------------------------------------------------------------------------------------
// esp_netif.h, esp_netif_types.h

pub const esp_netif_t = opaque {};
/// esp_ip4_addr_t: the address in network byte order.
pub const esp_ip4_addr_t = extern struct { addr: u32 };
pub const esp_netif_ip_info_t = extern struct {
    ip: esp_ip4_addr_t,
    netmask: esp_ip4_addr_t,
    gw: esp_ip4_addr_t,
};

pub extern fn esp_netif_init() esp_err_t;
pub extern fn esp_netif_get_ip_info(netif: *esp_netif_t, ip_info: *esp_netif_ip_info_t) esp_err_t;

// ---------------------------------------------------------------------------------------------------------------
// protocol_examples_common.h (examples/common_components/protocol_examples_common)

/// EXAMPLE_NETIF_DESC_STA
pub const EXAMPLE_NETIF_DESC_STA = "example_netif_sta";
pub extern fn example_connect() esp_err_t;
pub extern fn get_example_netif_from_desc(desc: [*:0]const u8) ?*esp_netif_t;

// ---------------------------------------------------------------------------------------------------------------
// esp_spiffs.h

pub const esp_vfs_spiffs_conf_t = extern struct {
    base_path: [*:0]const u8,
    partition_label: ?[*:0]const u8,
    max_files: usize,
    format_if_mount_failed: bool,
};

pub extern fn esp_vfs_spiffs_register(conf: *const esp_vfs_spiffs_conf_t) esp_err_t;

// ---------------------------------------------------------------------------------------------------------------
// freertos/task.h

pub const TaskHandle_t = ?*opaque {};
pub const TaskFunction_t = *const fn (parameters: ?*anyopaque) callconv(.c) void;
pub const BaseType_t = c_int;
pub const UBaseType_t = c_uint;
pub const TickType_t = u32;
pub const pdPASS: BaseType_t = 1;
/// tskNO_AFFINITY
const no_affinity: BaseType_t = if (enabled("FREERTOS_SMP")) -1 else 0x7FFFFFFF;

extern fn xTaskCreatePinnedToCore(
    task: TaskFunction_t,
    name: [*:0]const u8,
    stack_depth: u32,
    parameters: ?*anyopaque,
    priority: UBaseType_t,
    created_task: ?*TaskHandle_t,
    core_id: BaseType_t,
) BaseType_t;
pub extern fn vTaskDelete(task: TaskHandle_t) void;
pub extern fn vTaskDelay(ticks: TickType_t) void;

/// xTaskCreate (an inline function of task.h): a task that runs on any core.
pub fn xTaskCreate(task: TaskFunction_t, name: [*:0]const u8, stack_depth: u32, parameters: ?*anyopaque, priority: UBaseType_t, created_task: ?*TaskHandle_t) BaseType_t {
    return xTaskCreatePinnedToCore(task, name, stack_depth, parameters, priority, created_task, no_affinity);
}

/// pdMS_TO_TICKS
pub fn msToTicks(ms: u32) TickType_t {
    return @intCast(@as(u64, ms) * sdkconfig.FREERTOS_HZ / 1000);
}

// ---------------------------------------------------------------------------------------------------------------
// led_strip.h (component espressif/led_strip)

pub const led_strip_handle_t = *opaque {};

pub extern fn led_strip_set_pixel(strip: led_strip_handle_t, index: u32, red: u32, green: u32, blue: u32) esp_err_t;
pub extern fn led_strip_refresh(strip: led_strip_handle_t) esp_err_t;
pub extern fn led_strip_clear(strip: led_strip_handle_t) esp_err_t;

// ---------------------------------------------------------------------------------------------------------------
// lwip/sockets.h: the receive timeout of a socket (a struct timeval of newlib, time_t is 64 bit)

pub const SOL_SOCKET: c_int = 0xfff;
pub const SO_RCVTIMEO: c_int = 0x1006;
pub const timeval = extern struct {
    sec: i64,
    usec: c_long,
};

// ---------------------------------------------------------------------------------------------------------------
// idf_shim.c

/// A strip of `max_leds` LEDs on the RMT peripheral at the GPIO (led_strip_new_rmt_device, 10 MHz, without DMA).
pub extern fn shim_led_strip_new(gpio: c_int, max_leds: u32, strip: *led_strip_handle_t) esp_err_t;
/// Starts SNTP with the server and waits up to `timeout_ms` for the time; ESP_ERR_NOT_SUPPORTED before ESP-IDF 5.1.
pub extern fn shim_sntp_sync(server: [*:0]const u8, timeout_ms: u32) esp_err_t;
