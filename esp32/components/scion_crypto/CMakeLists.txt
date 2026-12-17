# The cryptography of zsnet on the ESP32 (hashes, ECDSA signatures, AES-128-GCM, X25519): the mbedTLS (PSA) of ESP-IDF,
# with its SHA and AES accelerators, called by the Zig library through the functions of scion_crypto.c (declared in
# src/sys/espidf.zig, `sys.idf_crypto`). The Wi-Fi of ESP-IDF links most of that code anyway, std.crypto would add
# about 190 KB. The component scion links it after the library.
idf_component_register(SRCS "scion_crypto.c"
        REQUIRES mbedtls)
