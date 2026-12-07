# TLS for the https endhost API of zsnet on the ESP32: the mbedTLS of ESP-IDF with its certificate bundle
# (CONFIG_MBEDTLS_CERTIFICATE_BUNDLE), called by the Zig library through the functions of scion_tls.c (declared in
# src/sys/espidf.zig, `sys.idf_tls`). The component scion links it after the library.
idf_component_register(SRCS "scion_tls.c"
        PRIV_INCLUDE_DIRS "${CMAKE_CURRENT_LIST_DIR}/../../../include"
        REQUIRES mbedtls lwip)
