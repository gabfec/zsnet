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

// The ESP-IDF calls of the firmware (main.zig) whose arguments are built by C macros or are structs with bit-fields
// whose layout depends on the version of the component (led_strip 2.x and 3.x, CONFIG_LWIP_SNTP_MAX_SERVERS): written
// in C, so that the compiler of the IDF lays them out from the headers. Everything else main.zig calls directly.

#include "esp_err.h"
#include "esp_idf_version.h"
#include "freertos/FreeRTOS.h"
#include "led_strip.h"

#if ESP_IDF_VERSION > ESP_IDF_VERSION_VAL(5, 1, 0)
#include "esp_netif_sntp.h"
#endif

// Taken from BLINK example
// https://github.com/espressif/esp-idf/blob/dbce23f8a449eb436b0b574726fe6ce9a6df67cc/examples/get-started/blink/main/blink_example_main.c#L44
esp_err_t shim_led_strip_new(int gpio, uint32_t max_leds, led_strip_handle_t *strip)
{
	led_strip_config_t strip_config = {
		.strip_gpio_num = gpio,
		.max_leds = max_leds,
	};
	led_strip_rmt_config_t rmt_config = {
		.resolution_hz = 10 * 1000 * 1000, // 10MHz
		.flags.with_dma = false,
	};
	return led_strip_new_rmt_device(&strip_config, &rmt_config, strip);
}

// Starts SNTP with one server (ESP_NETIF_SNTP_DEFAULT_CONFIG) and waits up to timeout_ms for the time. Returns the
// result of esp_netif_sntp_sync_wait, ESP_ERR_NOT_SUPPORTED before ESP-IDF 5.1 (no esp_netif_sntp).
esp_err_t shim_sntp_sync(const char *server, uint32_t timeout_ms)
{
#if ESP_IDF_VERSION > ESP_IDF_VERSION_VAL(5, 1, 0)
	esp_sntp_config_t sntp_config = ESP_NETIF_SNTP_DEFAULT_CONFIG(server);
	esp_netif_sntp_init(&sntp_config);
	return esp_netif_sntp_sync_wait(pdMS_TO_TICKS(timeout_ms));
#else
	(void)server;
	(void)timeout_ms;
	return ESP_ERR_NOT_SUPPORTED;
#endif
}
