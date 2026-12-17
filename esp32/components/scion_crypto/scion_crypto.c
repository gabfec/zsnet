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

// The cryptography of zsnet with the mbedTLS (PSA) of ESP-IDF (`sys.idf_crypto` of src/sys/espidf.zig): hashes and
// ECDSA signatures for src/control_plane/pki/cert.zig, AES-128-GCM, the AES of header protection and X25519 for
// src/quic. The keys are imported for each call and destroyed after it, so that nothing outlives a call (the key slots
// of PSA are limited) and the Zig side keeps plain bytes. The functions return 0 or more, or a negative code.

#include <stddef.h>
#include <stdint.h>
#include <string.h>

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

// Imports a key for one operation
static psa_status_t import_key(psa_key_type_t type, size_t bits, psa_key_usage_t usage, psa_algorithm_t alg,
	const uint8_t *key, size_t key_len, psa_key_id_t *id)
{
	psa_status_t status = psa_crypto_init();
	if (status != PSA_SUCCESS) {
		return status;
	}
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_set_key_type(&attributes, type);
	psa_set_key_bits(&attributes, bits);
	psa_set_key_usage_flags(&attributes, usage);
	psa_set_key_algorithm(&attributes, alg);
	return psa_import_key(&attributes, key, key_len, id);
}

// Encrypts (encrypt != 0) or decrypts the data in place with AES-128-GCM and the associated data. Encrypting writes the
// tag, decrypting checks it: 0, -1 if mbedTLS fails, -2 if the data does not authenticate.
int scion_crypto_aes128_gcm(int encrypt, const uint8_t key[16], const uint8_t nonce[12], const uint8_t *ad,
	size_t ad_len, uint8_t *data, size_t len, uint8_t tag[16])
{
	psa_key_id_t id = PSA_KEY_ID_NULL;
	if (import_key(PSA_KEY_TYPE_AES, 128, encrypt ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT, PSA_ALG_GCM, key,
		    16, &id)
		!= PSA_SUCCESS) {
		return -1;
	}
	psa_aead_operation_t op = PSA_AEAD_OPERATION_INIT;
	psa_status_t status = encrypt ? psa_aead_encrypt_setup(&op, id, PSA_ALG_GCM)
				      : psa_aead_decrypt_setup(&op, id, PSA_ALG_GCM);
	if (status == PSA_SUCCESS) {
		status = psa_aead_set_nonce(&op, nonce, 12);
	}
	if (status == PSA_SUCCESS) {
		status = psa_aead_update_ad(&op, ad, ad_len);
	}
	// ESP-IDF sets MBEDTLS_PSA_ASSUME_EXCLUSIVE_BUFFERS, so the input and the output of PSA must not overlap: the data
	// goes through a buffer and back. The bytes written never pass the bytes read.
	uint8_t buf[256];
	size_t read = 0, written = 0, out = 0;
	while (status == PSA_SUCCESS && read < len) {
		const size_t n = len - read < sizeof(buf) ? len - read : sizeof(buf);
		status = psa_aead_update(&op, data + read, n, buf, sizeof(buf), &out);
		if (status == PSA_SUCCESS) {
			memcpy(data + written, buf, out);
			read += n;
			written += out;
		}
	}
	if (status == PSA_SUCCESS && encrypt) {
		size_t tag_len = 0;
		status = psa_aead_finish(&op, buf, sizeof(buf), &out, tag, 16, &tag_len);
	} else if (status == PSA_SUCCESS) {
		status = psa_aead_verify(&op, buf, sizeof(buf), &out, tag, 16);
	}
	if (status == PSA_SUCCESS && written + out == len) {
		memcpy(data + written, buf, out);
		written += out;
	}
	if (status != PSA_SUCCESS) {
		psa_aead_abort(&op);
	}
	psa_destroy_key(id);
	if (status == PSA_ERROR_INVALID_SIGNATURE) {
		return -2;
	}
	return status == PSA_SUCCESS && written == len ? 0 : -1;
}

// Encrypts one block with AES-128 (the mask of header protection): 0 or -1.
int scion_crypto_aes128_block(const uint8_t key[16], const uint8_t in[16], uint8_t out[16])
{
	psa_key_id_t id = PSA_KEY_ID_NULL;
	if (import_key(PSA_KEY_TYPE_AES, 128, PSA_KEY_USAGE_ENCRYPT, PSA_ALG_ECB_NO_PADDING, key, 16, &id) != PSA_SUCCESS) {
		return -1;
	}
	size_t len = 0;
	const psa_status_t status = psa_cipher_encrypt(id, PSA_ALG_ECB_NO_PADDING, in, 16, out, 16, &len);
	psa_destroy_key(id);
	return status == PSA_SUCCESS && len == 16 ? 0 : -1;
}

// X25519 with a secret key: the public key (peer NULL) or the shared secret with the public key of the peer, 0 or -1.
int scion_crypto_x25519(const uint8_t secret[32], const uint8_t *peer, uint8_t out[32])
{
	psa_key_id_t id = PSA_KEY_ID_NULL;
	if (import_key(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY), 255, PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH,
		    secret, 32, &id)
		!= PSA_SUCCESS) {
		return -1;
	}
	size_t len = 0;
	const psa_status_t status = peer == NULL ? psa_export_public_key(id, out, 32, &len)
						 : psa_raw_key_agreement(PSA_ALG_ECDH, id, peer, 32, out, 32, &len);
	psa_destroy_key(id);
	return status == PSA_SUCCESS && len == 32 ? 0 : -1;
}
