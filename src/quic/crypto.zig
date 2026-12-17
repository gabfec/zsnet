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

//! The cryptography of QUIC (RFC 9001) with the only cipher suite of the client, TLS_AES_128_GCM_SHA256: the key
//! schedule helpers of TLS 1.3 (HKDF-Expand-Label), the initial secrets, packet protection and header protection, and
//! the key exchange X25519.
//!
//! On the ESP32 AES-128-GCM, the AES of header protection and X25519 are the mbedTLS of ESP-IDF (`sys.idf_crypto`,
//! with the AES accelerator), which its Wi-Fi links anyway; the keys stay bytes here. HKDF and SHA-256 are
//! `std.crypto` everywhere: they are small, and the TLS transcript is a running hash that is copied for its snapshots.

const std = @import("std");
const sys = @import("../sys.zig");
const idf = sys.is_espidf;

const Sha256 = std.crypto.hash.sha2.Sha256;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
pub const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
const Aes128 = std.crypto.core.aes.Aes128;
const Aes128Gcm = std.crypto.aead.aes_gcm.Aes128Gcm;

pub const HASH_LEN = Sha256.digest_length;
pub const KEY_LEN = 16;
pub const IV_LEN = 12;
pub const TAG_LEN = 16;
/// The length of the sample of a packet that header protection uses.
pub const SAMPLE_LEN = 16;

pub const Secret = [HASH_LEN]u8;

/// The salt of the initial secrets of QUIC version 1.
const INITIAL_SALT = [_]u8{
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
};

/// HKDF-Expand-Label of TLS 1.3 (RFC 8446, section 7.1), with the label prefix "tls13 ".
pub fn expandLabel(out: []u8, secret: Secret, comptime label: []const u8, context: []const u8) void {
    var info: [2 + 1 + 6 + label.len + 1 + HASH_LEN]u8 = undefined;
    std.mem.writeInt(u16, info[0..2], @intCast(out.len), .big);
    info[2] = 6 + label.len;
    @memcpy(info[3..9], "tls13 ");
    @memcpy(info[9..][0..label.len], label);
    info[9 + label.len] = @intCast(context.len);
    @memcpy(info[10 + label.len ..][0..context.len], context);
    Hkdf.expand(out, info[0 .. 10 + label.len + context.len], secret);
}

/// Derive-Secret of TLS 1.3: HKDF-Expand-Label of the hash of the transcript.
pub fn deriveSecret(secret: Secret, comptime label: []const u8, transcript_hash: [HASH_LEN]u8) Secret {
    var out: Secret = undefined;
    expandLabel(&out, secret, label, &transcript_hash);
    return out;
}

pub fn hmac(key: []const u8, msg: []const u8) [HASH_LEN]u8 {
    var out: [HASH_LEN]u8 = undefined;
    HmacSha256.create(&out, msg, key);
    return out;
}

/// An error of mbedTLS on the ESP32, which can only fail for lack of memory there.
pub const Error = error{OutOfMemory};

/// The keys of one direction of an encryption level: packet protection (AES-128-GCM) and header protection (on the
/// ESP32 the key, elsewhere its AES context).
pub const Keys = struct {
    key: [KEY_LEN]u8,
    iv: [IV_LEN]u8,
    hp: if (idf) [KEY_LEN]u8 else std.crypto.core.aes.AesEncryptCtx(Aes128),

    pub fn fromSecret(secret: Secret) Keys {
        var k: Keys = undefined;
        k.init(secret);
        return k;
    }

    /// Derives the keys in place: a Keys with the AES context of std.crypto is 1.6 KB, so the connection does not build
    /// them on the stack and copy them.
    pub fn init(k: *Keys, secret: Secret) void {
        expandLabel(&k.key, secret, "quic key", "");
        expandLabel(&k.iv, secret, "quic iv", "");
        var hp: [KEY_LEN]u8 = undefined;
        expandLabel(&hp, secret, "quic hp", "");
        k.hp = if (idf) hp else Aes128.initEnc(hp);
    }

    /// Sets an optional of keys (a field of the connection) to the keys of the secret, in place.
    pub fn set(slot: *?Keys, secret: Secret) void {
        slot.* = @as(Keys, undefined);
        slot.*.?.init(secret);
    }

    fn nonce(self: *const Keys, pn: u64) [IV_LEN]u8 {
        var n = self.iv;
        var pn_bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &pn_bytes, pn, .big);
        for (n[IV_LEN - 8 ..], pn_bytes) |*b, p| b.* ^= p;
        return n;
    }

    /// Encrypts the payload in place (the tag is written after it) with the header as associated data.
    pub fn seal(self: *const Keys, pn: u64, header: []const u8, payload: []u8, tag: *[TAG_LEN]u8) Error!void {
        if (idf) {
            if (self.gcmIdf(true, pn, header, payload, tag) != 0) return error.OutOfMemory;
            return;
        }
        Aes128Gcm.encrypt(payload, tag, payload, header, self.nonce(pn), self.key);
    }

    /// Decrypts the payload in place. `error.AuthenticationFailed` if it does not authenticate.
    pub fn open(self: *const Keys, pn: u64, header: []const u8, payload: []u8, tag: [TAG_LEN]u8) error{AuthenticationFailed}!void {
        if (idf) {
            var t = tag;
            if (self.gcmIdf(false, pn, header, payload, &t) != 0) return error.AuthenticationFailed;
            return;
        }
        Aes128Gcm.decrypt(payload, payload, tag, header, self.nonce(pn), self.key) catch return error.AuthenticationFailed;
    }

    // AES-128-GCM in place with mbedTLS: 0, -1 if it fails, -2 if the payload does not authenticate
    fn gcmIdf(self: *const Keys, encrypt: bool, pn: u64, header: []const u8, payload: []u8, tag: *[TAG_LEN]u8) c_int {
        const n = self.nonce(pn);
        const enc: c_int = @intFromBool(encrypt);
        const c = sys.idf_crypto;
        return c.scion_crypto_aes128_gcm(enc, &self.key, &n, header.ptr, header.len, payload.ptr, payload.len, tag);
    }

    /// The header protection mask of a sample.
    pub fn mask(self: *const Keys, sample: *const [SAMPLE_LEN]u8) Error![SAMPLE_LEN]u8 {
        var out: [SAMPLE_LEN]u8 = undefined;
        if (idf) {
            if (sys.idf_crypto.scion_crypto_aes128_block(&self.hp, sample, &out) != 0) return error.OutOfMemory;
            return out;
        }
        self.hp.encrypt(&out, sample);
        return out;
    }
};

/// The public key of an X25519 secret key.
pub fn x25519Public(secret: [32]u8) Error![32]u8 {
    if (idf) {
        var out: [32]u8 = undefined;
        if (sys.idf_crypto.scion_crypto_x25519(&secret, null, &out) != 0) return error.OutOfMemory;
        return out;
    }
    return std.crypto.dh.X25519.recoverPublicKey(secret);
}

/// The shared secret of X25519 with the public key of the peer. `error.IdentityElement` if it is zero (a public key of
/// low order), as std.crypto has it.
pub fn x25519Shared(secret: [32]u8, peer: [32]u8) (Error || error{IdentityElement})![32]u8 {
    if (idf) {
        var out: [32]u8 = undefined;
        if (sys.idf_crypto.scion_crypto_x25519(&secret, &peer, &out) != 0) return error.OutOfMemory;
        if (std.mem.allEqual(u8, &out, 0)) return error.IdentityElement;
        return out;
    }
    return std.crypto.dh.X25519.scalarmult(secret, peer) catch error.IdentityElement;
}

/// The secrets of the Initial packets of a connection, derived from the destination connection ID of the first
/// Initial packet of the client.
pub fn initialSecrets(dcid: []const u8) struct { client: Secret, server: Secret } {
    const initial = Hkdf.extract(&INITIAL_SALT, dcid);
    var client: Secret = undefined;
    var server: Secret = undefined;
    expandLabel(&client, initial, "client in", "");
    expandLabel(&server, initial, "server in", "");
    return .{ .client = client, .server = server };
}

// The example of RFC 9001, appendix A
test "quic: initial keys of RFC 9001" {
    const dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const secrets = initialSecrets(&dcid);
    var expected_client: Secret = undefined;
    _ = try std.fmt.hexToBytes(&expected_client, "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea");
    try std.testing.expectEqualSlices(u8, &expected_client, &secrets.client);
    const keys = Keys.fromSecret(secrets.client);
    var expected_key: [16]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected_key, "1f369613dd76d5467730efcbe3b1a22d");
    try std.testing.expectEqualSlices(u8, &expected_key, &keys.key);
    var expected_iv: [12]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected_iv, "fa044b2f42a3fd3b46fb255c");
    try std.testing.expectEqualSlices(u8, &expected_iv, &keys.iv);

    // The header protection mask of the sample of the example
    var sample: [16]u8 = undefined;
    _ = try std.fmt.hexToBytes(&sample, "d1b1c98dd7689fb8ec11d242b123dc9b");
    var expected_mask: [5]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected_mask, "437b9aec36");
    try std.testing.expectEqualSlices(u8, &expected_mask, (try keys.mask(&sample))[0..5]);
}
