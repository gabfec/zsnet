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

//! The TLS server of the mock endhost API (host only, test code; csnet's mock uses mbedTLS): a minimal TLS 1.3 server
//! (RFC 8446) with TLS_AES_128_GCM_SHA256, X25519 and an ECDSA P-256 certificate, enough for the TLS client of the
//! library. It runs in the child process of the mock server, on a blocking socket with timeouts.

const std = @import("std");
const sys = @import("../../sys.zig");
const tls = std.crypto.tls;

const Sha256 = std.crypto.hash.sha2.Sha256;
const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;
const Aes = std.crypto.aead.aes_gcm.Aes128Gcm;
const X25519 = std.crypto.dh.X25519;
const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;

const gpa = sys.allocator;

/// The certificate and the key of the server.
pub const Identity = struct {
    cert_der: []u8,
    key: Ecdsa.KeyPair,

    /// Loads a certificate of the test data (PEM) and the key server.key (PKCS#8 PEM of a P-256 key).
    pub fn load(cert_path: []const u8, key_path: []const u8) !Identity {
        const cert_der = try pemDecode(cert_path, "CERTIFICATE");
        errdefer gpa.free(cert_der);
        const key_der = try pemDecode(key_path, "PRIVATE KEY");
        defer gpa.free(key_der);
        // The ECPrivateKey in the PKCS#8 structure: version 1, then the 32 bytes of the key (04 20)
        const at = std.mem.indexOf(u8, key_der, &.{ 0x02, 0x01, 0x01, 0x04, 0x20 }) orelse return error.InvalidKey;
        const secret = key_der[at + 5 ..][0..32].*;
        const key = try Ecdsa.KeyPair.fromSecretKey(try Ecdsa.SecretKey.fromBytes(secret));
        return .{ .cert_der = cert_der, .key = key };
    }

    pub fn deinit(self: *Identity) void {
        gpa.free(self.cert_der);
    }
};

fn pemDecode(path: []const u8, label: []const u8) ![]u8 {
    const pem = try sys.readFile(path);
    defer gpa.free(pem);
    var begin_buf: [64]u8 = undefined;
    var end_buf: [64]u8 = undefined;
    const begin_marker = try std.fmt.bufPrint(&begin_buf, "-----BEGIN {s}-----", .{label});
    const end_marker = try std.fmt.bufPrint(&end_buf, "-----END {s}-----", .{label});
    const start = (std.mem.indexOf(u8, pem, begin_marker) orelse return error.InvalidPem) + begin_marker.len;
    const end = std.mem.indexOfPos(u8, pem, start, end_marker) orelse return error.InvalidPem;
    var encoded: std.ArrayList(u8) = .empty;
    defer encoded.deinit(gpa);
    for (pem[start..end]) |c| if (c != '\n' and c != '\r') try encoded.append(gpa, c);
    const decoder = std.base64.standard.Decoder;
    const der = try gpa.alloc(u8, try decoder.calcSizeForSlice(encoded.items));
    errdefer gpa.free(der);
    try decoder.decode(der, encoded.items);
    return der;
}

// The keys of one direction
const Keys = struct {
    key: [Aes.key_length]u8,
    iv: [Aes.nonce_length]u8,
    seq: u64 = 0,

    fn init(secret: [32]u8) Keys {
        return .{
            .key = tls.hkdfExpandLabel(Hkdf, secret, "key", "", Aes.key_length),
            .iv = tls.hkdfExpandLabel(Hkdf, secret, "iv", "", Aes.nonce_length),
        };
    }

    fn nonce(self: *Keys) [Aes.nonce_length]u8 {
        var n = self.iv;
        var seq_bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &seq_bytes, self.seq, .big);
        for (n[4..], seq_bytes) |*b, s| b.* ^= s;
        self.seq += 1;
        return n;
    }
};

fn deriveSecret(secret: [32]u8, label: []const u8, transcript: Sha256) [32]u8 {
    var hash: [32]u8 = undefined;
    var copy = transcript;
    copy.final(&hash);
    return tls.hkdfExpandLabel(Hkdf, secret, label, &hash, 32);
}

fn readFull(fd: c_int, buf: []u8) bool {
    var got: usize = 0;
    while (got < buf.len) {
        var pfd = [1]sys.pollfd{.{ .fd = fd, .events = sys.POLLIN, .revents = 0 }};
        if (sys.pollFds(&pfd, 1, 10_000) <= 0) return false;
        const n = sys.recvFd(fd, buf[got..].ptr, buf.len - got, 0);
        if (n <= 0) return false;
        got += @intCast(n);
    }
    return true;
}

fn sendAll(fd: c_int, data: []const u8) bool {
    var rest = data;
    while (rest.len > 0) {
        const n = sys.sendFd(fd, rest.ptr, rest.len, sys.MSG_NOSIGNAL);
        if (n <= 0) return false;
        rest = rest[@intCast(n)..];
    }
    return true;
}

const Record = struct { content_type: u8, payload: []u8 };

/// A TLS connection of the server.
pub const Conn = struct {
    fd: c_int,
    read_keys: Keys,
    write_keys: Keys,
    // The plaintext of the last record that was not consumed
    pending: std.ArrayList(u8) = .empty,
    pending_start: usize = 0,
    record_buf: [5 + 16384 + 256]u8 = undefined,
    closed: bool = false,

    // Reads a record, null at the end of the connection
    fn readRecord(self: *Conn) ?Record {
        if (!readFull(self.fd, self.record_buf[0..5])) return null;
        const len = std.mem.readInt(u16, self.record_buf[3..5], .big);
        if (len > self.record_buf.len - 5) return null;
        if (!readFull(self.fd, self.record_buf[5..][0..len])) return null;
        return .{ .content_type = self.record_buf[0], .payload = self.record_buf[5..][0..len] };
    }

    // Reads and decrypts a record (skipping change_cipher_spec), and returns the inner content type and the
    // plaintext, null at the end of the connection or on failure
    fn readProtected(self: *Conn) ?Record {
        while (true) {
            const record = self.readRecord() orelse return null;
            if (record.content_type == 20) continue;
            if (record.content_type != 23 or record.payload.len < Aes.tag_length) return null;
            const ad = self.record_buf[0..5].*;
            const ciphertext = record.payload[0 .. record.payload.len - Aes.tag_length];
            const tag = record.payload[ciphertext.len..][0..Aes.tag_length].*;
            Aes.decrypt(ciphertext, ciphertext, tag, &ad, self.read_keys.nonce(), self.read_keys.key) catch return null;
            var end = ciphertext.len;
            while (end > 0 and ciphertext[end - 1] == 0) end -= 1;
            if (end == 0) return null;
            return .{ .content_type = ciphertext[end - 1], .payload = ciphertext[0 .. end - 1] };
        }
    }

    // Encrypts and sends a record with an inner content type
    fn writeProtected(self: *Conn, content_type: u8, data: []const u8) bool {
        const buf = gpa.alloc(u8, 5 + data.len + 1 + Aes.tag_length) catch return false;
        defer gpa.free(buf);
        buf[0] = 23;
        std.mem.writeInt(u16, buf[1..3], 0x0303, .big);
        std.mem.writeInt(u16, buf[3..5], @intCast(data.len + 1 + Aes.tag_length), .big);
        const plaintext = buf[5..][0 .. data.len + 1];
        @memcpy(plaintext[0..data.len], data);
        plaintext[data.len] = content_type;
        var tag: [Aes.tag_length]u8 = undefined;
        Aes.encrypt(plaintext, &tag, plaintext, buf[0..5], self.write_keys.nonce(), self.write_keys.key);
        buf[buf.len - Aes.tag_length ..][0..Aes.tag_length].* = tag;
        return sendAll(self.fd, buf);
    }

    /// Makes the handshake as the server. Null if it fails, also if the client rejects the server.
    pub fn accept(fd: c_int, identity: *const Identity) ?Conn {
        var conn: Conn = .{ .fd = fd, .read_keys = undefined, .write_keys = undefined };
        var transcript = Sha256.init(.{});

        // ClientHello
        const hello_record = conn.readRecord() orelse return null;
        if (hello_record.content_type != 22) return null;
        const hello = hello_record.payload;
        if (hello.len < 4 or hello[0] != 1) return null;
        transcript.update(hello);
        var pos: usize = 4 + 2 + 32;
        const session_id = hello[pos + 1 ..][0..hello[pos]];
        pos += 1 + session_id.len;
        pos += 2 + std.mem.readInt(u16, hello[pos..][0..2], .big);
        pos += 1 + hello[pos];
        const extensions_end = pos + 2 + std.mem.readInt(u16, hello[pos..][0..2], .big);
        pos += 2;
        var client_key: ?[32]u8 = null;
        while (pos + 4 <= extensions_end) {
            const ext_type = std.mem.readInt(u16, hello[pos..][0..2], .big);
            const ext_len = std.mem.readInt(u16, hello[pos + 2 ..][0..2], .big);
            const ext = hello[pos + 4 ..][0..ext_len];
            pos += 4 + ext_len;
            if (ext_type != 51) continue;
            var k: usize = 2;
            while (k + 4 <= ext.len) {
                const group = std.mem.readInt(u16, ext[k..][0..2], .big);
                const key_len = std.mem.readInt(u16, ext[k + 2 ..][0..2], .big);
                if (group == 0x001d and key_len == 32) client_key = ext[k + 4 ..][0..32].*;
                k += 4 + key_len;
            }
        }
        const peer_key = client_key orelse return null;

        // ServerHello with X25519 and TLS_AES_128_GCM_SHA256
        var seed: [32]u8 = undefined;
        sys.fillRandom(&seed);
        const key_pair = X25519.KeyPair.generateDeterministic(seed);
        const shared = X25519.scalarmult(key_pair.secret_key, peer_key) catch return null;
        var server_hello: std.ArrayList(u8) = .empty;
        defer server_hello.deinit(gpa);
        var random: [32]u8 = undefined;
        sys.fillRandom(&random);
        const body_len = 2 + 32 + 1 + session_id.len + 2 + 1 + 2 + 6 + 40;
        server_hello.appendSlice(gpa, &.{ 2, 0 }) catch return null;
        server_hello.appendSlice(gpa, &std.mem.toBytes(std.mem.nativeToBig(u16, @as(u16, @intCast(body_len))))) catch return null;
        server_hello.appendSlice(gpa, &.{ 3, 3 }) catch return null;
        server_hello.appendSlice(gpa, &random) catch return null;
        server_hello.append(gpa, @intCast(session_id.len)) catch return null;
        server_hello.appendSlice(gpa, session_id) catch return null;
        server_hello.appendSlice(gpa, &.{ 0x13, 0x01, 0, 0, 46, 0, 0x2b, 0, 2, 3, 4, 0, 0x33, 0, 36, 0, 0x1d, 0, 32 }) catch return null;
        server_hello.appendSlice(gpa, &key_pair.public_key) catch return null;
        transcript.update(server_hello.items);
        var record_header: [5]u8 = .{ 22, 3, 3, 0, 0 };
        std.mem.writeInt(u16, record_header[3..5], @intCast(server_hello.items.len), .big);
        if (!sendAll(fd, &record_header) or !sendAll(fd, server_hello.items)) return null;
        // The change_cipher_spec of the middlebox compatibility mode (RFC 8446, appendix D.4), after which the client of
        // std.crypto.tls expects the encrypted records
        if (!sendAll(fd, &.{ 20, 3, 3, 0, 1, 1 })) return null;

        // The handshake secrets
        const zeros: [32]u8 = @splat(0);
        const early_secret = Hkdf.extract(&.{}, &zeros);
        const empty_hash = tls.emptyHash(Sha256);
        const derived = tls.hkdfExpandLabel(Hkdf, early_secret, "derived", &empty_hash, 32);
        const handshake_secret = Hkdf.extract(&derived, &shared);
        const client_hs = deriveSecret(handshake_secret, "c hs traffic", transcript);
        const server_hs = deriveSecret(handshake_secret, "s hs traffic", transcript);
        conn.read_keys = .init(client_hs);
        conn.write_keys = .init(server_hs);

        // EncryptedExtensions, Certificate, CertificateVerify and Finished
        const encrypted_extensions = [_]u8{ 8, 0, 0, 2, 0, 0 };
        transcript.update(&encrypted_extensions);
        if (!conn.writeProtected(22, &encrypted_extensions)) return null;

        const cert_len = identity.cert_der.len;
        var certificate: std.ArrayList(u8) = .empty;
        defer certificate.deinit(gpa);
        const list_len = 3 + cert_len + 2;
        const msg_len = 1 + 3 + list_len;
        certificate.appendSlice(gpa, &.{ 11, @intCast(msg_len >> 16), @intCast((msg_len >> 8) & 0xff), @intCast(msg_len & 0xff), 0 }) catch return null;
        certificate.appendSlice(gpa, &.{ @intCast(list_len >> 16), @intCast((list_len >> 8) & 0xff), @intCast(list_len & 0xff) }) catch return null;
        certificate.appendSlice(gpa, &.{ @intCast(cert_len >> 16), @intCast((cert_len >> 8) & 0xff), @intCast(cert_len & 0xff) }) catch return null;
        certificate.appendSlice(gpa, identity.cert_der) catch return null;
        certificate.appendSlice(gpa, &.{ 0, 0 }) catch return null;
        transcript.update(certificate.items);
        if (!conn.writeProtected(22, certificate.items)) return null;

        var hash: [32]u8 = undefined;
        var copy = transcript;
        copy.final(&hash);
        // 64 spaces, the context string, a 0 and the hash of the transcript
        const context = "TLS 1.3, server CertificateVerify";
        var content: [64 + context.len + 1 + 32]u8 = undefined;
        @memset(content[0..64], 0x20);
        @memcpy(content[64..][0..context.len], context);
        content[64 + context.len] = 0;
        @memcpy(content[64 + context.len + 1 ..], &hash);
        const signature = identity.key.sign(&content, null) catch return null;
        var der_buf: [Ecdsa.Signature.der_encoded_length_max]u8 = undefined;
        const der = signature.toDer(&der_buf);
        var verify: std.ArrayList(u8) = .empty;
        defer verify.deinit(gpa);
        const verify_len = 2 + 2 + der.len;
        verify.appendSlice(gpa, &.{ 15, 0, 0, @intCast(verify_len), 0x04, 0x03, 0, @intCast(der.len) }) catch return null;
        verify.appendSlice(gpa, der) catch return null;
        transcript.update(verify.items);
        if (!conn.writeProtected(22, verify.items)) return null;

        copy = transcript;
        copy.final(&hash);
        const finished_key = tls.hkdfExpandLabel(Hkdf, server_hs, "finished", "", 32);
        const verify_data = tls.hmac(Hmac, &hash, finished_key);
        const finished = [_]u8{ 20, 0, 0, 32 } ++ verify_data;
        transcript.update(&finished);
        if (!conn.writeProtected(22, &finished)) return null;

        // The application secrets, and the Finished of the client, which it does not send if it rejects the server
        const derived_master = tls.hkdfExpandLabel(Hkdf, handshake_secret, "derived", &empty_hash, 32);
        const master_secret = Hkdf.extract(&derived_master, &zeros);
        const client_ap = deriveSecret(master_secret, "c ap traffic", transcript);
        const server_ap = deriveSecret(master_secret, "s ap traffic", transcript);
        const client_finished = conn.readProtected() orelse return null;
        if (client_finished.content_type != 22 or client_finished.payload.len < 4 or client_finished.payload[0] != 20) return null;
        conn.read_keys = .init(client_ap);
        conn.write_keys = .init(server_ap);
        return conn;
    }

    pub fn deinit(self: *Conn) void {
        self.pending.deinit(gpa);
    }

    /// Receives application data: the number of bytes, 0 at the end of the connection or after close_notify, -1 on
    /// failure.
    pub fn recv(self: *Conn, buf: []u8) isize {
        while (self.pending_start == self.pending.items.len) {
            if (self.closed) return 0;
            const record = self.readProtected() orelse return 0;
            switch (record.content_type) {
                23 => {
                    self.pending.clearRetainingCapacity();
                    self.pending_start = 0;
                    self.pending.appendSlice(gpa, record.payload) catch return -1;
                },
                21 => {
                    self.closed = true;
                    return 0;
                },
                else => {},
            }
        }
        const n = @min(buf.len, self.pending.items.len - self.pending_start);
        @memcpy(buf[0..n], self.pending.items[self.pending_start..][0..n]);
        self.pending_start += n;
        return @intCast(n);
    }

    /// Sends application data, returns whether it could.
    pub fn send(self: *Conn, data: []const u8) bool {
        var rest = data;
        while (rest.len > 0) {
            const n = @min(rest.len, 16384);
            if (!self.writeProtected(23, rest[0..n])) return false;
            rest = rest[n..];
        }
        return true;
    }

    /// Sends close_notify.
    pub fn closeNotify(self: *Conn) void {
        _ = self.writeProtected(21, &.{ 1, 0 });
    }
};
