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

//! The TLS 1.3 client handshake of QUIC (RFC 8446 and RFC 9001), without records: the handshake messages are carried in
//! the CRYPTO frames of the encryption levels. What the client supports:
//!
//! * the cipher suite TLS_AES_128_GCM_SHA256 and the key exchange X25519 (no HelloRetryRequest, no PSK, no 0-RTT),
//! * server certificates with ECDSA keys on P-256 or P-384 and the signature schemes ecdsa_secp256r1_sha256 and
//!   ecdsa_secp384r1_sha384, verified against the CAs of the configuration (chain, validity and server name) if it has
//!   some; without CAs the server is not verified at all (like the picotls backend of csnet),
//! * one ALPN protocol, which the server must select, and the SNI.

const std = @import("std");
const sys = @import("../sys.zig");
const crypto = @import("crypto.zig");
const cert = @import("../control_plane/pki/cert.zig");
const Certificate = cert.Certificate;
const der = @import("../control_plane/pki/der.zig");

const gpa = sys.allocator;
const Sha256 = std.crypto.hash.sha2.Sha256;
const X25519 = std.crypto.dh.X25519;

/// The encryption levels of QUIC that carry handshake messages.
pub const Level = enum(u2) { initial = 0, handshake = 1, application = 2 };

/// A TLS alert, which ends the handshake; QUIC sends it as the crypto error 0x100 + alert.
pub const Alert = enum(u8) {
    unexpected_message = 10,
    handshake_failure = 40,
    bad_certificate = 42,
    unsupported_certificate = 43,
    certificate_expired = 45,
    illegal_parameter = 47,
    decode_error = 50,
    decrypt_error = 51,
    internal_error = 80,
    missing_extension = 109,
    no_application_protocol = 120,
};

pub const TlsError = error{ TlsAlert, OutOfMemory };

const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
const GROUP_X25519: u16 = 0x001d;
const SIG_ECDSA_P256_SHA256: u16 = 0x0403;
const SIG_ECDSA_P384_SHA384: u16 = 0x0503;

const EXT_SERVER_NAME: u16 = 0;
const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
const EXT_ALPN: u16 = 16;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_KEY_SHARE: u16 = 51;
const EXT_QUIC_TRANSPORT_PARAMETERS: u16 = 57;

const MSG_CLIENT_HELLO: u8 = 1;
const MSG_SERVER_HELLO: u8 = 2;
const MSG_NEW_SESSION_TICKET: u8 = 4;
const MSG_ENCRYPTED_EXTENSIONS: u8 = 8;
const MSG_CERTIFICATE: u8 = 11;
const MSG_CERTIFICATE_REQUEST: u8 = 13;
const MSG_CERTIFICATE_VERIFY: u8 = 15;
const MSG_FINISHED: u8 = 20;

/// The random of a HelloRetryRequest (RFC 8446, section 4.1.3).
const HRR_RANDOM = [_]u8{
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
};

/// The largest handshake message that is accepted (the certificate chain is the largest one).
const MAX_MESSAGE_LEN = 16 * 1024;

/// The CA certificates that the server is verified against, parsed from PEM. Owns their encodings.
pub const CaStore = struct {
    der: []u8,
    certs: []Certificate,

    /// Parses the CERTIFICATE blocks of a PEM text. `error.Invalid` if there is none or one is not a certificate
    /// that the client can use.
    pub fn parse(pem: []const u8) error{ Invalid, OutOfMemory }!CaStore {
        const buf = try gpa.alloc(u8, pem.len);
        errdefer gpa.free(buf);
        var certs: std.ArrayList(Certificate) = .empty;
        errdefer certs.deinit(gpa);
        var pos: usize = 0;
        var used: usize = 0;
        while (der.pemBlock(pem, pos, "CERTIFICATE", buf[used..]) catch return error.Invalid) |block| {
            try certs.append(gpa, Certificate.parse(block.der) catch return error.Invalid);
            used += block.der.len;
            pos = block.end;
        }
        if (certs.items.len == 0) return error.Invalid;
        return .{ .der = buf, .certs = try certs.toOwnedSlice(gpa) };
    }

    pub fn deinit(self: *CaStore) void {
        gpa.free(self.certs);
        gpa.free(self.der);
    }
};

/// The incoming handshake bytes of an encryption level, reassembled from CRYPTO frames that may arrive out of order.
const CryptoIn = struct {
    /// The bytes from `offset`: the received ones and the gaps between them.
    buf: std.ArrayList(u8) = .empty,
    /// Whether the byte at the same index of `buf` was received.
    have: std.ArrayList(bool) = .empty,
    /// The offset in the stream of the first byte of `buf`.
    offset: u64 = 0,

    fn deinit(self: *CryptoIn) void {
        self.buf.deinit(gpa);
        self.have.deinit(gpa);
    }

    fn add(self: *CryptoIn, offset: u64, data: []const u8) TlsError!void {
        const end = offset + data.len;
        if (end <= self.offset) return; // retransmitted bytes that were consumed
        if (end - self.offset > MAX_MESSAGE_LEN * 2) return error.TlsAlert;
        const start: usize = if (offset > self.offset) @intCast(offset - self.offset) else 0;
        const skip: usize = if (offset < self.offset) @intCast(self.offset - offset) else 0;
        const new_len: usize = @intCast(end - self.offset);
        if (self.buf.items.len < new_len) {
            const old = self.buf.items.len;
            try self.buf.resize(gpa, new_len);
            try self.have.resize(gpa, new_len);
            @memset(self.have.items[old..], false);
        }
        @memcpy(self.buf.items[start..new_len], data[skip..]);
        @memset(self.have.items[start..new_len], true);
    }

    /// The length of the received bytes from the start, without a gap.
    fn contiguous(self: *const CryptoIn) usize {
        return std.mem.indexOfScalar(bool, self.have.items, false) orelse self.have.items.len;
    }

    fn consume(self: *CryptoIn, n: usize) void {
        @memmove(self.buf.items[0 .. self.buf.items.len - n], self.buf.items[n..]);
        self.buf.shrinkRetainingCapacity(self.buf.items.len - n);
        @memmove(self.have.items[0 .. self.have.items.len - n], self.have.items[n..]);
        self.have.shrinkRetainingCapacity(self.have.items.len - n);
        self.offset += n;
    }
};

const State = enum { wait_server_hello, wait_encrypted_extensions, wait_certificate, wait_certificate_verify, wait_finished, connected };

pub const Tls = struct {
    alpn: []u8,
    server_name: ?[]u8,
    ca: ?CaStore,

    state: State = .wait_server_hello,
    alert: Alert = .internal_error,
    /// Why the handshake failed, with `alert`, for the log; empty if the alert says it all (a malformed message).
    failure: []const u8 = "",
    secret_key: [32]u8 = undefined,
    transcript: Sha256 = Sha256.init(.{}),
    crypto_in: [3]CryptoIn = .{ .{}, .{}, .{} },
    /// The handshake messages of the client to send at each level.
    crypto_out: [3]std.ArrayList(u8) = .{ .empty, .empty, .empty },

    handshake_secret: crypto.Secret = undefined,
    client_handshake: crypto.Secret = undefined,
    server_handshake: crypto.Secret = undefined,
    client_application: crypto.Secret = undefined,
    server_application: crypto.Secret = undefined,
    /// Set when the secrets of the level are derived, for the connection to install the keys.
    has_handshake_keys: bool = false,
    has_application_keys: bool = false,

    /// The transport parameters of the server (a copy).
    peer_transport_params: []u8 = &.{},
    /// The public key of the certificate of the server, to verify CertificateVerify, if the server is verified.
    server_key: ?cert.PublicKey = null,

    /// `error.Invalid` for an ALPN that is empty or longer than 255 bytes, or CAs that cannot be parsed.
    pub fn init(alpn: []const u8, server_name: ?[]const u8, ca_pem: ?[]const u8) error{ Invalid, OutOfMemory }!Tls {
        if (alpn.len == 0 or alpn.len > 255) return error.Invalid;
        if (server_name) |n| if (n.len > 255) return error.Invalid;
        // Out of line: inlined, the certificate parsing took 14 KB of stack (on the ESP32) on every call, also without
        // CA certificates
        var ca: ?CaStore = if (ca_pem) |p| try @call(.never_inline, CaStore.parse, .{p}) else null;
        errdefer if (ca) |*c| c.deinit();
        const a = try gpa.dupe(u8, alpn);
        errdefer gpa.free(a);
        const sni = if (server_name) |n| try gpa.dupe(u8, n) else null;
        return .{ .alpn = a, .server_name = sni, .ca = ca };
    }

    pub fn deinit(self: *Tls) void {
        gpa.free(self.alpn);
        if (self.server_name) |n| gpa.free(n);
        if (self.ca) |*c| c.deinit();
        for (&self.crypto_in) |*c| c.deinit();
        for (&self.crypto_out) |*c| c.deinit(gpa);
        if (self.peer_transport_params.len > 0) gpa.free(self.peer_transport_params);
        std.crypto.secureZero(u8, &self.secret_key);
    }

    pub fn isComplete(self: *const Tls) bool {
        return self.state == .connected;
    }

    fn fail(self: *Tls, alert: Alert) TlsError {
        return self.failBecause(alert, "");
    }

    fn failBecause(self: *Tls, alert: Alert, reason: []const u8) TlsError {
        self.alert = alert;
        self.failure = reason;
        return error.TlsAlert;
    }

    /// Writes the ClientHello with the transport parameters of the client into the output of the Initial level.
    pub fn start(self: *Tls, transport_params: []const u8) TlsError!void {
        var random: [32]u8 = undefined;
        sys.fillRandom(&random);
        sys.fillRandom(&self.secret_key);
        const public_key = X25519.recoverPublicKey(self.secret_key);

        var exts: std.ArrayList(u8) = .empty;
        defer exts.deinit(gpa);
        if (self.server_name) |name| {
            // ServerNameList: one host_name
            const body_len = 2 + 1 + 2 + name.len;
            try putExt(&exts, EXT_SERVER_NAME, body_len);
            try put16(&exts, @intCast(1 + 2 + name.len));
            try exts.append(gpa, 0);
            try put16(&exts, @intCast(name.len));
            try exts.appendSlice(gpa, name);
        }
        try putExt(&exts, EXT_SUPPORTED_GROUPS, 4);
        try put16(&exts, 2);
        try put16(&exts, GROUP_X25519);
        try putExt(&exts, EXT_SIGNATURE_ALGORITHMS, 6);
        try put16(&exts, 4);
        try put16(&exts, SIG_ECDSA_P256_SHA256);
        try put16(&exts, SIG_ECDSA_P384_SHA384);
        try putExt(&exts, EXT_ALPN, 2 + 1 + self.alpn.len);
        try put16(&exts, @intCast(1 + self.alpn.len));
        try exts.append(gpa, @intCast(self.alpn.len));
        try exts.appendSlice(gpa, self.alpn);
        try putExt(&exts, EXT_SUPPORTED_VERSIONS, 3);
        try exts.appendSlice(gpa, &.{ 2, 0x03, 0x04 });
        try putExt(&exts, EXT_KEY_SHARE, 2 + 4 + 32);
        try put16(&exts, 4 + 32);
        try put16(&exts, GROUP_X25519);
        try put16(&exts, 32);
        try exts.appendSlice(gpa, &public_key);
        try putExt(&exts, EXT_QUIC_TRANSPORT_PARAMETERS, transport_params.len);
        try exts.appendSlice(gpa, transport_params);

        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(gpa);
        try put16(&body, 0x0303); // legacy_version
        try body.appendSlice(gpa, &random);
        try body.append(gpa, 0); // legacy_session_id: empty in QUIC
        try put16(&body, 2);
        try put16(&body, TLS_AES_128_GCM_SHA256);
        try body.appendSlice(gpa, &.{ 1, 0 }); // legacy_compression_methods: null
        try put16(&body, @intCast(exts.items.len));
        try body.appendSlice(gpa, exts.items);

        try self.writeMessage(.initial, MSG_CLIENT_HELLO, body.items);
    }

    fn writeMessage(self: *Tls, level: Level, msg_type: u8, body: []const u8) TlsError!void {
        const out = &self.crypto_out[@intFromEnum(level)];
        const start_len = out.items.len;
        try out.append(gpa, msg_type);
        try put24(out, @intCast(body.len));
        try out.appendSlice(gpa, body);
        self.transcript.update(out.items[start_len..]);
    }

    /// Takes the bytes of a CRYPTO frame of a level and processes the handshake messages that are complete.
    pub fn receive(self: *Tls, level: Level, offset: u64, data: []const u8) TlsError!void {
        const in = &self.crypto_in[@intFromEnum(level)];
        try in.add(offset, data);
        while (true) {
            const avail = in.contiguous();
            if (avail < 4) return;
            const len = std.mem.readInt(u24, in.buf.items[1..4], .big);
            if (len > MAX_MESSAGE_LEN) return self.fail(.decode_error);
            if (avail < 4 + len) return;
            const msg = in.buf.items[0 .. 4 + len];
            try self.handleMessage(level, msg);
            in.consume(4 + len);
        }
    }

    fn handleMessage(self: *Tls, level: Level, msg: []const u8) TlsError!void {
        const msg_type = msg[0];
        const body = msg[4..];
        const expected_level: Level = switch (self.state) {
            .wait_server_hello => .initial,
            .connected => .application,
            else => .handshake,
        };
        if (level != expected_level) return self.fail(.unexpected_message);

        switch (self.state) {
            .wait_server_hello => {
                if (msg_type != MSG_SERVER_HELLO) return self.fail(.unexpected_message);
                try self.handleServerHello(body);
                self.transcript.update(msg);
                try self.deriveHandshakeSecrets();
                self.state = .wait_encrypted_extensions;
            },
            .wait_encrypted_extensions => {
                if (msg_type != MSG_ENCRYPTED_EXTENSIONS) return self.fail(.unexpected_message);
                try self.handleEncryptedExtensions(body);
                self.transcript.update(msg);
                self.state = .wait_certificate;
            },
            .wait_certificate => {
                if (msg_type == MSG_CERTIFICATE_REQUEST) {
                    return self.failBecause(.handshake_failure, "the server asks for a client certificate");
                }
                if (msg_type != MSG_CERTIFICATE) return self.fail(.unexpected_message);
                try self.handleCertificate(body);
                self.transcript.update(msg);
                self.state = .wait_certificate_verify;
            },
            .wait_certificate_verify => {
                if (msg_type != MSG_CERTIFICATE_VERIFY) return self.fail(.unexpected_message);
                try self.handleCertificateVerify(body);
                self.transcript.update(msg);
                self.state = .wait_finished;
            },
            .wait_finished => {
                if (msg_type != MSG_FINISHED) return self.fail(.unexpected_message);
                try self.handleFinished(body);
                self.transcript.update(msg);
                self.deriveApplicationSecrets();
                // The Finished of the client
                const finished = self.finishedMac(self.client_handshake);
                try self.writeMessage(.handshake, MSG_FINISHED, &finished);
                self.state = .connected;
            },
            .connected => {
                // NewSessionTicket and other post-handshake messages are not used
                if (msg_type != MSG_NEW_SESSION_TICKET) return self.fail(.unexpected_message);
            },
        }
    }

    fn handleServerHello(self: *Tls, body: []const u8) TlsError!void {
        var r: Reader = .{ .buf = body };
        _ = r.int(u16) catch return self.fail(.decode_error);
        const random = r.bytes(32) catch return self.fail(.decode_error);
        if (std.mem.eql(u8, random, &HRR_RANDOM)) {
            return self.failBecause(.handshake_failure, "HelloRetryRequest, which is not supported");
        }
        const session_id = r.vec(u8) catch return self.fail(.decode_error);
        if (session_id.len != 0) return self.fail(.illegal_parameter);
        const suite = r.int(u16) catch return self.fail(.decode_error);
        if (suite != TLS_AES_128_GCM_SHA256) {
            return self.failBecause(.illegal_parameter, "a cipher suite that was not offered");
        }
        const compression = r.int(u8) catch return self.fail(.decode_error);
        if (compression != 0) return self.fail(.illegal_parameter);
        var exts: Reader = .{ .buf = r.vec(u16) catch return self.fail(.decode_error) };

        var version_ok = false;
        var shared: ?[32]u8 = null;
        while (!exts.atEnd()) {
            const ty = exts.int(u16) catch return self.fail(.decode_error);
            var data: Reader = .{ .buf = exts.vec(u16) catch return self.fail(.decode_error) };
            switch (ty) {
                EXT_SUPPORTED_VERSIONS => version_ok = (data.int(u16) catch return self.fail(.decode_error)) == 0x0304,
                EXT_KEY_SHARE => {
                    const group = data.int(u16) catch return self.fail(.decode_error);
                    const key = data.vec(u16) catch return self.fail(.decode_error);
                    if (group != GROUP_X25519 or key.len != 32) {
                        return self.failBecause(.illegal_parameter, "a key share that was not offered");
                    }
                    shared = X25519.scalarmult(self.secret_key, key[0..32].*) catch return self.fail(.illegal_parameter);
                },
                else => {},
            }
        }
        if (!version_ok) return self.failBecause(.illegal_parameter, "the server does not speak TLS 1.3");
        const s = shared orelse return self.failBecause(.missing_extension, "no key share");
        const zeros: [crypto.HASH_LEN]u8 = @splat(0);
        const early = crypto.Hkdf.extract(&.{0}, &zeros);
        const derived = crypto.deriveSecret(early, "derived", emptyHash());
        self.handshake_secret = crypto.Hkdf.extract(&derived, &s);
    }

    fn transcriptHash(self: *const Tls) [crypto.HASH_LEN]u8 {
        var h = self.transcript;
        return h.finalResult();
    }

    fn deriveHandshakeSecrets(self: *Tls) TlsError!void {
        const th = self.transcriptHash();
        self.client_handshake = crypto.deriveSecret(self.handshake_secret, "c hs traffic", th);
        self.server_handshake = crypto.deriveSecret(self.handshake_secret, "s hs traffic", th);
        self.has_handshake_keys = true;
    }

    fn deriveApplicationSecrets(self: *Tls) void {
        const zeros: [crypto.HASH_LEN]u8 = @splat(0);
        const derived = crypto.deriveSecret(self.handshake_secret, "derived", emptyHash());
        const master = crypto.Hkdf.extract(&derived, &zeros);
        const th = self.transcriptHash();
        self.client_application = crypto.deriveSecret(master, "c ap traffic", th);
        self.server_application = crypto.deriveSecret(master, "s ap traffic", th);
        self.has_application_keys = true;
    }

    fn handleEncryptedExtensions(self: *Tls, body: []const u8) TlsError!void {
        var r: Reader = .{ .buf = body };
        var exts: Reader = .{ .buf = r.vec(u16) catch return self.fail(.decode_error) };
        var alpn_ok = false;
        var have_params = false;
        while (!exts.atEnd()) {
            const ty = exts.int(u16) catch return self.fail(.decode_error);
            const data = exts.vec(u16) catch return self.fail(.decode_error);
            switch (ty) {
                EXT_ALPN => {
                    var d: Reader = .{ .buf = data };
                    var list: Reader = .{ .buf = d.vec(u16) catch return self.fail(.decode_error) };
                    const proto = list.vec(u8) catch return self.fail(.decode_error);
                    if (!list.atEnd() or !std.mem.eql(u8, proto, self.alpn)) {
                        return self.failBecause(.no_application_protocol, "the server chose another ALPN");
                    }
                    alpn_ok = true;
                },
                EXT_QUIC_TRANSPORT_PARAMETERS => {
                    if (self.peer_transport_params.len > 0) gpa.free(self.peer_transport_params);
                    self.peer_transport_params = try gpa.dupe(u8, data);
                    have_params = true;
                },
                else => {},
            }
        }
        // QUIC requires ALPN and the transport parameters
        if (!alpn_ok) return self.failBecause(.no_application_protocol, "the server chose no ALPN");
        if (!have_params) return self.failBecause(.missing_extension, "no QUIC transport parameters");
    }

    fn handleCertificate(self: *Tls, body: []const u8) TlsError!void {
        var r: Reader = .{ .buf = body };
        const context = r.vec(u8) catch return self.fail(.decode_error);
        if (context.len != 0) return self.fail(.illegal_parameter);
        var list: Reader = .{ .buf = r.vec(u24) catch return self.fail(.decode_error) };

        // The certificates of the chain (the first one is the certificate of the server)
        var chain: [8][]const u8 = undefined;
        var n: usize = 0;
        while (!list.atEnd()) {
            const data = list.vec(u24) catch return self.fail(.decode_error);
            _ = list.vec(u16) catch return self.fail(.decode_error);
            if (n == chain.len) return self.failBecause(.bad_certificate, "the certificate chain is too long");
            chain[n] = data;
            n += 1;
        }
        if (n == 0) return self.fail(.decode_error);

        // Without CAs, the server is not verified
        const store = self.ca orelse return;
        const leaf = Certificate.parse(chain[0]) catch {
            return self.failBecause(.bad_certificate, "the server certificate cannot be parsed");
        };
        try self.verifyChain(&store, &leaf, chain[1..n]);
        if (self.server_name) |name| {
            if (!matchesName(&leaf, name)) {
                return self.failBecause(.bad_certificate, "the certificate is not for the server name");
            }
        }
        self.server_key = leaf.public_key;
    }

    // Verifies the certificate of the server: it is issued by a CA of the store, possibly through the intermediate
    // certificates of the chain, and every certificate is valid now.
    fn verifyChain(self: *Tls, store: *const CaStore, leaf: *const Certificate, intermediates: []const []const u8) TlsError!void {
        const now = sys.realtime().sec;
        var current = leaf.*;
        var depth: usize = 0;
        while (depth <= intermediates.len) : (depth += 1) {
            if (now < current.not_before or now > current.not_after) {
                return self.failBecause(.certificate_expired, "a certificate is not valid now (is the clock set?)");
            }
            for (store.certs) |*ca| {
                if (isIssuer(ca) and now >= ca.not_before and now <= ca.not_after and current.isSignedBy(ca)) return;
            }
            var next: ?Certificate = null;
            for (intermediates) |raw| {
                const c = Certificate.parse(raw) catch continue;
                if (isIssuer(&c) and current.isSignedBy(&c)) {
                    next = c;
                    break;
                }
            }
            current = next orelse {
                return self.failBecause(.bad_certificate, "the certificate is not issued by a trusted CA");
            };
        }
        return self.failBecause(.bad_certificate, "the certificate chain is too long to reach a trusted CA");
    }

    fn handleCertificateVerify(self: *Tls, body: []const u8) TlsError!void {
        var r: Reader = .{ .buf = body };
        const scheme = r.int(u16) catch return self.fail(.decode_error);
        const signature = r.vec(u16) catch return self.fail(.decode_error);
        const key = self.server_key orelse return; // the server is not verified
        const hash: cert.HashAlg = switch (scheme) {
            SIG_ECDSA_P256_SHA256 => .sha256,
            SIG_ECDSA_P384_SHA384 => .sha384,
            else => return self.failBecause(.illegal_parameter, "a signature scheme that was not offered"),
        };
        const prefix = @as([64]u8, @splat(' ')) ++ "TLS 1.3, server CertificateVerify\x00".*;
        const th = self.transcriptHash();
        cert.verifySignature(key, hash, &.{ &prefix, &th }, signature) catch {
            return self.failBecause(.decrypt_error, "the CertificateVerify signature is wrong");
        };
    }

    fn finishedMac(self: *const Tls, base: crypto.Secret) [crypto.HASH_LEN]u8 {
        var key: [crypto.HASH_LEN]u8 = undefined;
        crypto.expandLabel(&key, base, "finished", "");
        return crypto.hmac(&key, &self.transcriptHash());
    }

    fn handleFinished(self: *Tls, body: []const u8) TlsError!void {
        const expected = self.finishedMac(self.server_handshake);
        if (body.len != expected.len or !std.crypto.timing_safe.eql([crypto.HASH_LEN]u8, body[0..crypto.HASH_LEN].*, expected)) {
            return self.failBecause(.decrypt_error, "the Finished MAC of the server is wrong");
        }
    }
};

fn emptyHash() [crypto.HASH_LEN]u8 {
    var out: [crypto.HASH_LEN]u8 = undefined;
    Sha256.hash("", &out, .{});
    return out;
}

// A certificate that may issue certificates: a CA (basic constraints, or version 1), whose key usage allows it.
fn isIssuer(c: *const Certificate) bool {
    const is_ca = (c.has_basic_constraints and c.is_ca) or c.version < 3;
    return is_ca and (!c.has_key_usage or c.hasKeyUsage(cert.KU_KEY_CERT_SIGN));
}

fn eqlIgnoreCase(a: []const u8, b: []const u8) bool {
    return std.ascii.eqlIgnoreCase(a, b);
}

// Whether a DNS name of a certificate matches the server name, with a wildcard in the leftmost label ("*.example.com")
fn dnsNameMatches(pattern: []const u8, name: []const u8) bool {
    if (eqlIgnoreCase(pattern, name)) return true;
    if (pattern.len > 2 and pattern[0] == '*' and pattern[1] == '.') {
        const dot = std.mem.indexOfScalar(u8, name, '.') orelse return false;
        return eqlIgnoreCase(pattern[1..], name[dot..]);
    }
    return false;
}

const OID_COMMON_NAME = der.oid("2.5.4.3");

/// Whether the certificate is valid for the server name: one of its DNS names matches it, or, if it has none, its
/// common name (as mbedTLS checks it for csnet).
fn matchesName(c: *const Certificate, name: []const u8) bool {
    if (c.subject_alt_names.len > 0) {
        var r = der.Reader.init(c.subject_alt_names);
        var has_dns = false;
        while (!r.atEnd()) {
            const e = r.next() catch return false;
            if (e.tag != der.CONTEXT_SPECIFIC | 2) continue; // dNSName [2] IA5String
            has_dns = true;
            if (dnsNameMatches(e.content, name)) return true;
        }
        if (has_dns) return false;
    }
    var outer = der.Reader.init(c.subject);
    var nr = (outer.next() catch return false).reader();
    while (!nr.atEnd()) {
        var set = (nr.expect(der.SET) catch return false).reader();
        while (!set.atEnd()) {
            var atv = (set.expect(der.SEQUENCE) catch return false).reader();
            const id = (atv.expect(der.OID) catch return false).content;
            const value = (atv.next() catch return false).content;
            if (std.mem.eql(u8, id, OID_COMMON_NAME) and dnsNameMatches(value, name)) return true;
        }
    }
    return false;
}

/// A reader of the vectors of TLS (big endian lengths).
const Reader = struct {
    buf: []const u8,
    pos: usize = 0,

    fn atEnd(self: *const Reader) bool {
        return self.pos >= self.buf.len;
    }

    fn bytes(self: *Reader, n: usize) error{Truncated}![]const u8 {
        if (self.buf.len - self.pos < n) return error.Truncated;
        defer self.pos += n;
        return self.buf[self.pos..][0..n];
    }

    fn int(self: *Reader, comptime T: type) error{Truncated}!T {
        const b = try self.bytes(@divExact(@typeInfo(T).int.bits, 8));
        return std.mem.readInt(T, b[0..@divExact(@typeInfo(T).int.bits, 8)], .big);
    }

    /// A vector with a length of the type.
    fn vec(self: *Reader, comptime L: type) error{Truncated}![]const u8 {
        return self.bytes(try self.int(L));
    }
};

fn put16(out: *std.ArrayList(u8), v: u16) error{OutOfMemory}!void {
    var b: [2]u8 = undefined;
    std.mem.writeInt(u16, &b, v, .big);
    try out.appendSlice(gpa, &b);
}

fn put24(out: *std.ArrayList(u8), v: u24) error{OutOfMemory}!void {
    var b: [3]u8 = undefined;
    std.mem.writeInt(u24, &b, v, .big);
    try out.appendSlice(gpa, &b);
}

fn putExt(out: *std.ArrayList(u8), ty: u16, len: usize) error{OutOfMemory}!void {
    try put16(out, ty);
    try put16(out, @intCast(len));
}

test "tls: names of certificates" {
    try std.testing.expect(dnsNameMatches("quic.test", "QUIC.test"));
    try std.testing.expect(dnsNameMatches("*.example.com", "a.example.com"));
    try std.testing.expect(!dnsNameMatches("*.example.com", "a.b.example.com.org"));
    try std.testing.expect(!dnsNameMatches("other.test", "quic.test"));
}

test "tls: the CA store rejects what is not a certificate" {
    try std.testing.expectError(error.Invalid, CaStore.parse("-----BEGIN CERTIFICATE-----\nnot a certificate\n-----END CERTIFICATE-----\n"));
    try std.testing.expectError(error.Invalid, CaStore.parse("no PEM at all"));
}

test "tls: the ALPN and the server name are checked" {
    try std.testing.expectError(error.Invalid, Tls.init("", null, null));
    const long: [256]u8 = @splat('a');
    try std.testing.expectError(error.Invalid, Tls.init(&long, null, null));
    var t = try Tls.init("test", "quic.test", null);
    t.deinit();
}
