# The firmware is main.zig, which the component scion compiles with the library (see ../CMakeLists.txt and
# ../components/scion/CMakeLists.txt). idf_shim.c holds the few ESP-IDF calls whose arguments only C can build
# (initializer macros, structs with bit-fields that differ between versions of led_strip).
idf_component_register(SRCS "idf_shim.c"
        INCLUDE_DIRS "."
        REQUIRES scion esp_netif esp_event nvs_flash spiffs freertos esp_system protocol_examples_common)

spiffs_create_partition_image(storage ../spiffs_partition FLASH_IN_PROJECT)
