# The QUIC library of zsnet (src/quic, scion/scion_quic.h): plain Zig with its own cryptography (std.crypto). With
# CONFIG_CSNET_QUIC (Kconfig of this component), the component scion compiles it into libscion.a, so that it shares the
# cryptography and the certificate code with the library: this component only holds the configuration.
idf_component_register(REQUIRES scion)
