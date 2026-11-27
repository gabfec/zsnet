// The assertions of cmocka that the QUIC test server of csnet (quic_test_server.c, unchanged) uses. zsnet's tests are
// Zig tests, cmocka is not used: a failed assertion aborts the test program.

#pragma once

#include <stdio.h>
#include <stdlib.h>

#define assert_true(c)                                                                                                 \
	do {                                                                                                               \
		if (!(c)) {                                                                                                    \
			fprintf(stderr, "%s:%d: assertion failed: %s\n", __FILE__, __LINE__, #c);                                  \
			abort();                                                                                                   \
		}                                                                                                              \
	} while (0)
#define assert_int_equal(a, b) assert_true((a) == (b))
#define assert_non_null(p) assert_true((p) != NULL)
