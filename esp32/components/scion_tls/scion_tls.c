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

// TLS of the https endhost API with the mbedTLS of ESP-IDF, for src/control_plane/endhost_api/tls.zig (`sys.idf_tls` of
// src/sys/espidf.zig). It is the mbedTLS code of csnet's connectrpc.c: TLS 1.2 or 1.3 on a blocking socket of the
// library, whose timeout fails a send or a receive, the server verified for its name with the CA certificates of a PEM
// file or the certificate bundle of ESP-IDF. The functions return 0 or more, SCION_TLS_WANT_READ & co. after an
// interrupted send or receive, or a negative SCION_ERR code.

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <sys/socket.h>

#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#include "esp_crt_bundle.h"
#include "scion/scion.h"
#include "sdkconfig.h"

#define SCION_TLS_WANT_READ (-1001)
#define SCION_TLS_WANT_WRITE (-1002)
#define SCION_TLS_CLOSE_NOTIFY (-1003)

// The TLS configuration of an https server
struct scion_tls_config {
	mbedtls_ssl_config conf;
	mbedtls_x509_crt ca; // the trust anchors, empty with the certificate bundle of ESP-IDF
};

// A TLS connection on a socket of the library
struct scion_tls {
	mbedtls_ssl_context ssl;
	int fd;
};

void scion_tls_config_free(struct scion_tls_config *config)
{
	if (config == NULL) {
		return;
	}
	mbedtls_ssl_config_free(&config->conf);
	mbedtls_x509_crt_free(&config->ca);
	free(config);
}

// Sets up the TLS configuration, with the CA certificates of PEM data with its terminating NUL, or with the certificate
// bundle of ESP-IDF if it is NULL
int scion_tls_config_new(const unsigned char *ca_pem, size_t ca_pem_len, struct scion_tls_config **config)
{
	if (psa_crypto_init() != PSA_SUCCESS) {
		return SCION_ERR_TLS_SETUP_FAIL;
	}
	struct scion_tls_config *new_config = calloc(1, sizeof(*new_config));
	if (new_config == NULL) {
		return SCION_ERR_MEM_ALLOC_FAIL;
	}
	mbedtls_ssl_config_init(&new_config->conf);
	mbedtls_x509_crt_init(&new_config->ca);

	int ret = 0;
	if (mbedtls_ssl_config_defaults(
			&new_config->conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT)
		!= 0) {
		ret = SCION_ERR_TLS_SETUP_FAIL;
	} else if (ca_pem != NULL) {
		// Certificates that mbedTLS cannot parse are left out, but at least one has to be valid
		if (mbedtls_x509_crt_parse(&new_config->ca, ca_pem, ca_pem_len) < 0 || new_config->ca.raw.p == NULL) {
			ret = SCION_ERR_TLS_SETUP_FAIL;
		} else {
			mbedtls_ssl_conf_ca_chain(&new_config->conf, &new_config->ca, NULL);
		}
	} else {
#ifdef CONFIG_MBEDTLS_CERTIFICATE_BUNDLE
		ret = esp_crt_bundle_attach(&new_config->conf) == ESP_OK ? 0 : SCION_ERR_TLS_SETUP_FAIL;
#else
		ret = SCION_ERR_NOT_SUPPORTED;
#endif
	}
	if (ret != 0) {
		scion_tls_config_free(new_config);
		return ret;
	}
	// The server has to have a valid certificate for its name, with TLS 1.2 or 1.3
	mbedtls_ssl_conf_authmode(&new_config->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
	mbedtls_ssl_conf_min_tls_version(&new_config->conf, MBEDTLS_SSL_VERSION_TLS1_2);
	*config = new_config;
	return 0;
}

// Sends bytes of TLS over the socket, for mbedTLS. The socket has a timeout, after which the call fails.
static int tls_send(void *ctx, const unsigned char *buf, size_t len)
{
	ssize_t sent = send(*(const int *)ctx, buf, len < INT_MAX ? len : INT_MAX, 0);
	if (sent >= 0) {
		return (int)sent;
	}
	return errno == EINTR ? MBEDTLS_ERR_SSL_WANT_WRITE : MBEDTLS_ERR_NET_SEND_FAILED;
}

// Receives bytes of TLS from the socket, for mbedTLS, which takes 0 as the end of the connection
static int tls_recv(void *ctx, unsigned char *buf, size_t len)
{
	ssize_t received = recv(*(const int *)ctx, buf, len < INT_MAX ? len : INT_MAX, 0);
	if (received >= 0) {
		return (int)received;
	}
	return errno == EINTR ? MBEDTLS_ERR_SSL_WANT_READ : MBEDTLS_ERR_NET_RECV_FAILED;
}

// What the library makes of a result of mbedTLS that is not a length
static int result(int ret, int error)
{
	switch (ret) {
	case MBEDTLS_ERR_SSL_WANT_READ:
		return SCION_TLS_WANT_READ;
	case MBEDTLS_ERR_SSL_WANT_WRITE:
		return SCION_TLS_WANT_WRITE;
	case MBEDTLS_ERR_SSL_ALLOC_FAILED:
		return SCION_ERR_MEM_ALLOC_FAIL;
	default:
		return error;
	}
}

// Creates a TLS connection on a connected socket, whose certificate is verified for a name or an IP address
int scion_tls_new(struct scion_tls_config *config, int fd, const char *hostname, struct scion_tls **tls)
{
	struct scion_tls *new_tls = calloc(1, sizeof(*new_tls));
	if (new_tls == NULL) {
		return SCION_ERR_MEM_ALLOC_FAIL;
	}
	new_tls->fd = fd;
	mbedtls_ssl_init(&new_tls->ssl);
	int ret = mbedtls_ssl_setup(&new_tls->ssl, &config->conf);
	if (ret == 0) {
		// The name that the certificate has to have, which is also the server name of SNI
		ret = mbedtls_ssl_set_hostname(&new_tls->ssl, hostname);
	}
	if (ret != 0) {
		mbedtls_ssl_free(&new_tls->ssl);
		free(new_tls);
		return ret == MBEDTLS_ERR_SSL_ALLOC_FAILED ? SCION_ERR_MEM_ALLOC_FAIL : SCION_ERR_TLS_SETUP_FAIL;
	}
	mbedtls_ssl_set_bio(&new_tls->ssl, &new_tls->fd, tls_send, tls_recv, NULL);
	*tls = new_tls;
	return 0;
}

// Goes on with the handshake: 0 when it is done
int scion_tls_handshake(struct scion_tls *tls)
{
	int ret = mbedtls_ssl_handshake(&tls->ssl);
	return ret == 0 ? 0 : result(ret, SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL);
}

// After WANT_READ or WANT_WRITE, the caller calls again with the same data
int scion_tls_write(struct scion_tls *tls, const unsigned char *buf, size_t len)
{
	int ret = mbedtls_ssl_write(&tls->ssl, buf, len);
	return ret >= 0 ? ret : result(ret, SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL);
}

// Returns 0 at the end of the connection without close_notify, and SCION_TLS_CLOSE_NOTIFY with it
int scion_tls_read(struct scion_tls *tls, unsigned char *buf, size_t len)
{
	for (;;) {
		int ret = mbedtls_ssl_read(&tls->ssl, buf, len);
		if (ret >= 0) {
			return ret;
		}
		if (ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
			return SCION_TLS_CLOSE_NOTIFY;
		}
		// A ticket of TLS 1.3 that follows the handshake
		if (ret != MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
			return result(ret, SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL);
		}
	}
}

// Sends close_notify, best effort, and frees the connection
void scion_tls_free(struct scion_tls *tls)
{
	if (tls == NULL) {
		return;
	}
	(void)mbedtls_ssl_close_notify(&tls->ssl);
	mbedtls_ssl_free(&tls->ssl);
	free(tls);
}
