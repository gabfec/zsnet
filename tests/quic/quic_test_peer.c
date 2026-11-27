// Copyright 2026 ETH Zurich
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

// The QUIC test server of csnet (quic_test_server.c with ngtcp2, picotls and mbedTLS) behind a small API for the Zig
// tests of the QUIC library (src/quic/quic_tests.zig), which do not know the layout of struct quic_test_server.

#include <stdlib.h>
#include <string.h>

#include "quic_test_server.h"

struct quic_test_server *quic_test_peer_start(struct scion_network *network, int mode, size_t bulk_len,
	size_t stream_window, size_t drop_every, struct sockaddr_in *addr)
{
	struct quic_test_server *server = calloc(1, sizeof(*server));
	if (server == NULL) {
		return NULL;
	}
	server->mode = (enum quic_test_mode)mode;
	server->bulk_len = bulk_len;
	server->stream_window = stream_window;
	server->drop_every = drop_every;
	quic_test_server_start(server, network);
	*addr = server->addr;
	return server;
}

// Stops the server and returns what it saw; the received data stays valid until quic_test_peer_free().
void quic_test_peer_stop(struct quic_test_server *server, bool *handshake_done, bool *received_fin,
	const uint8_t **received, size_t *received_len)
{
	quic_test_server_stop(server);
	*handshake_done = server->handshake_done;
	*received_fin = server->received_fin;
	*received = server->received;
	*received_len = server->received_len;
}

void quic_test_peer_free(struct quic_test_server *server)
{
	quic_test_server_free(server);
	free(server);
}

const char *quic_test_peer_data_dir(void)
{
	return QUIC_TEST_DATA_DIR;
}
