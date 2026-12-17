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

// Hashes and ECDSA signatures with the mbedTLS (PSA) of ESP-IDF, for src/control_plane/pki/cert.zig (`sys.idf_crypto`
// of src/sys/espidf.zig). The functions return 0 or more, or a negative code.

#include <stddef.h>
#include <stdint.h>

#include <psa/crypto.h>

// A part of a message (an extern struct in Zig)
struct scion_crypto_part {
	const uint8_t *ptr;
	size_t len;
};

// The hash algorithms in the order of `cert.HashAlg`
static psa_algorithm_t hash_alg(int alg)
{
	switch (alg) {
	case 0:
		return PSA_ALG_SHA_256;
	case 1:
		return PSA_ALG_SHA_384;
	case 2:
		return PSA_ALG_SHA_512;
	default:
		return PSA_ALG_NONE;
	}
}

// Hashes the parts into out (64 bytes): the length of the digest, or -1.
int scion_crypto_hash(int alg, const struct scion_crypto_part *parts, size_t n, uint8_t *out)
{
	const psa_algorithm_t psa_alg = hash_alg(alg);
	if (psa_alg == PSA_ALG_NONE || psa_crypto_init() != PSA_SUCCESS) {
		return -1;
	}
	psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
	psa_status_t status = psa_hash_setup(&op, psa_alg);
	for (size_t i = 0; status == PSA_SUCCESS && i < n; i++) {
		status = psa_hash_update(&op, parts[i].ptr, parts[i].len);
	}
	size_t len = 0;
	if (status == PSA_SUCCESS) {
		status = psa_hash_finish(&op, out, 64, &len);
	}
	if (status != PSA_SUCCESS) {
		psa_hash_abort(&op);
		return -1;
	}
	return (int)len;
}

// Verifies an ECDSA signature (r and s, each of the length of the order) of a digest of a hash algorithm with a public
// key of P-256 or P-384 (bits), the uncompressed point (SEC1): 0 if it is valid, -1 if the key is invalid, -2 if the
// signature is invalid.
int scion_crypto_ecdsa_verify(size_t bits, int alg, const uint8_t *key, size_t key_len, const uint8_t *digest,
	size_t digest_len, const uint8_t *signature, size_t signature_len)
{
	const psa_algorithm_t psa_alg = PSA_ALG_ECDSA(hash_alg(alg));
	if (hash_alg(alg) == PSA_ALG_NONE || psa_crypto_init() != PSA_SUCCESS) {
		return -1;
	}
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attributes, bits);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_VERIFY_HASH);
	psa_set_key_algorithm(&attributes, psa_alg);
	psa_key_id_t id = PSA_KEY_ID_NULL;
	if (psa_import_key(&attributes, key, key_len, &id) != PSA_SUCCESS) {
		return -1;
	}
	const psa_status_t status = psa_verify_hash(id, psa_alg, digest, digest_len, signature, signature_len);
	psa_destroy_key(id);
	return status == PSA_SUCCESS ? 0 : -2;
}
