# Hashes and ECDSA signatures for zsnet on the ESP32: the mbedTLS (PSA) of ESP-IDF, with its SHA accelerator, called by
# the Zig library through the functions of scion_crypto.c (declared in src/sys/espidf.zig, `sys.idf_crypto`). The
# Wi-Fi of ESP-IDF links that code anyway, the curves of std.crypto would add about 150 KB. The component scion links
# it after the library.
idf_component_register(SRCS "scion_crypto.c"
        REQUIRES mbedtls)
