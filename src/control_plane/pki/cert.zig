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

//! X.509 certificates (csnet: lib/control_plane/pki/cert.c, with what mbedTLS does for it there): parsing, the rules
//! of the certificates of the control-plane PKI of SCION, ECDSA signatures and the verification of a certificate by
//! its issuer. Parsing does not copy: a `Certificate` points into the encoding it was parsed from. Also used by the
//! TLS of the QUIC client. https://docs.scion.org/en/latest/cryptography/certificates.html
//!
//! Only ECDSA keys on P-256 and P-384 and the signature algorithms ECDSA with SHA-256, SHA-384 and SHA-512 are
//! supported (`std.crypto`); the control-plane PKI allows nothing else except P-521, which `std.crypto` lacks.
//!
//! On the ESP32 the hashes and the signatures are the mbedTLS of ESP-IDF (`sys.idf_crypto`), which its Wi-Fi links
//! anyway: the curves of `std.crypto` would add about 150 KB there. A key is then the SEC1 encoding of its point, which
//! must be uncompressed, and mbedTLS checks that it is on the curve when it verifies a signature.

const std = @import("std");
const Ia = @import("../../ia.zig").Ia;
const der = @import("der.zig");
const sys = @import("../../sys.zig");
const Element = der.Element;
const Reader = der.Reader;
const DerError = der.DerError;

const P256 = std.crypto.ecc.P256;
const P384 = std.crypto.ecc.P384;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Sha384 = std.crypto.hash.sha2.Sha384;
const Sha512 = std.crypto.hash.sha2.Sha512;

// The OIDs of SCION, see https://docs.scion.org/en/latest/cryptography/certificates.html
pub const OID_SCION_IA = der.oid("1.3.6.1.4.1.55324.1.2.1");
const OID_SCION_KP_SENSITIVE = der.oid("1.3.6.1.4.1.55324.1.3.1");
const OID_SCION_KP_REGULAR = der.oid("1.3.6.1.4.1.55324.1.3.2");
const OID_SCION_KP_ROOT = der.oid("1.3.6.1.4.1.55324.1.3.3");

pub const OID_ECDSA_SHA256 = der.oid("1.2.840.10045.4.3.2");
pub const OID_ECDSA_SHA384 = der.oid("1.2.840.10045.4.3.3");
pub const OID_ECDSA_SHA512 = der.oid("1.2.840.10045.4.3.4");
pub const OID_SHA256 = der.oid("2.16.840.1.101.3.4.2.1");
pub const OID_SHA384 = der.oid("2.16.840.1.101.3.4.2.2");
pub const OID_SHA512 = der.oid("2.16.840.1.101.3.4.2.3");
const OID_EC_PUBLIC_KEY = der.oid("1.2.840.10045.2.1");
const OID_P256 = der.oid("1.2.840.10045.3.1.7");
const OID_P384 = der.oid("1.3.132.0.34");

const OID_BASIC_CONSTRAINTS = der.oid("2.5.29.19");
const OID_KEY_USAGE = der.oid("2.5.29.15");
const OID_EXT_KEY_USAGE = der.oid("2.5.29.37");
const OID_SUBJECT_KEY_ID = der.oid("2.5.29.14");
const OID_AUTHORITY_KEY_ID = der.oid("2.5.29.35");
const OID_SUBJECT_ALT_NAME = der.oid("2.5.29.17");
const OID_CERT_POLICIES = der.oid("2.5.29.32");
const OID_NS_CERT_TYPE = der.oid("2.16.840.1.113730.1.1");

const OID_SERVER_AUTH = der.oid("1.3.6.1.5.5.7.3.1");
const OID_CLIENT_AUTH = der.oid("1.3.6.1.5.5.7.3.2");
const OID_TIME_STAMPING = der.oid("1.3.6.1.5.5.7.3.8");

/// The bits of the key usage extension (the first byte of the bit string, as mbedTLS has them).
pub const KU_DIGITAL_SIGNATURE: u16 = 0x80;
pub const KU_KEY_CERT_SIGN: u16 = 0x04;

pub const CertType = enum { invalid, sensitive, regular, root, ca, as };

/// The hash function of a signature.
pub const HashAlg = enum { sha256, sha384, sha512 };

/// A public key: a point of a curve (on the ESP32 its uncompressed SEC1 encoding, see the top).
pub const PublicKey = union(enum) {
    p256: if (sys.is_espidf) [65]u8 else P256,
    p384: if (sys.is_espidf) [97]u8 else P384,
};

/// A parsed X.509 certificate. The slices point into the encoding it was parsed from.
pub const Certificate = struct {
    /// The whole encoding.
    raw: []const u8,
    /// The encoding of the TBSCertificate, which the issuer signed.
    tbs: []const u8,
    version: u8,
    /// The content of the serial number (as mbedTLS has it in `serial`).
    serial: []const u8,
    sig_alg: HashAlg,
    /// The DER encoding of the ECDSA signature of the issuer.
    signature: []const u8,
    /// The encodings of the issuer and subject names (tag and length included, `issuer_raw` of mbedTLS).
    issuer: []const u8,
    subject: []const u8,
    not_before: i64,
    not_after: i64,
    public_key: PublicKey,
    has_key_usage: bool = false,
    key_usage: u16 = 0,
    /// The content of the extended key usage extension (a sequence of OIDs), empty if there is none.
    ext_key_usage: []const u8 = &.{},
    has_basic_constraints: bool = false,
    basic_constraints_critical: bool = false,
    is_ca: bool = false,
    /// The path length constraint, -1 if there is none.
    path_len: i32 = -1,
    subject_key_id: []const u8 = &.{},
    subject_key_id_critical: bool = false,
    authority_key_id: []const u8 = &.{},
    authority_key_id_critical: bool = false,
    /// The content of the subject alternative names (a sequence of GeneralName), empty if there is none.
    subject_alt_names: []const u8 = &.{},

    /// Parses a DER encoded certificate as `mbedtls_x509_crt_parse_der` does for the features above.
    /// `error.Malformed` for anything else, also for an unknown critical extension.
    pub fn parse(buf: []const u8) DerError!Certificate {
        var outer = Reader.init(buf);
        const cert_el = try outer.expect(der.SEQUENCE);
        if (!outer.atEnd()) return error.Malformed;
        var cr = cert_el.reader();
        const tbs_el = try cr.expect(der.SEQUENCE);
        const outer_alg = try cr.algorithm();
        const sig_bits = try cr.expect(der.BIT_STRING);
        if (!cr.atEnd() or sig_bits.content.len < 1 or sig_bits.content[0] != 0) return error.Malformed;

        var r = tbs_el.reader();
        var version: u8 = 1;
        if (try r.optional(der.CONTEXT_SPECIFIC | der.CONSTRUCTED | 0)) |v| {
            var vr = v.reader();
            const n = try vr.int();
            if (!vr.atEnd() or n < 0 or n > 2) return error.Malformed;
            version = @intCast(n + 1);
        }
        const serial_el = try r.expect(der.INTEGER);
        if (serial_el.content.len == 0) return error.Malformed;
        const inner_alg = try r.algorithm();
        if (!std.mem.eql(u8, inner_alg.oid, outer_alg.oid)) return error.Malformed;
        const sig_alg = sigAlgOf(outer_alg.oid) orelse return error.Malformed;
        const issuer = try r.expect(der.SEQUENCE);
        var validity = (try r.expect(der.SEQUENCE)).reader();
        const not_before = try der.timeOf(try validity.next());
        const not_after = try der.timeOf(try validity.next());
        if (!validity.atEnd()) return error.Malformed;
        const subject = try r.expect(der.SEQUENCE);
        const public_key = try parsePublicKey(try r.expect(der.SEQUENCE));

        var cert: Certificate = .{
            .raw = cert_el.raw,
            .tbs = tbs_el.raw,
            .version = version,
            .serial = serial_el.content,
            .sig_alg = sig_alg,
            .signature = sig_bits.content[1..],
            .issuer = issuer.raw,
            .subject = subject.raw,
            .not_before = not_before,
            .not_after = not_after,
            .public_key = public_key,
        };

        // The unique identifiers are skipped
        _ = try r.optional(der.CONTEXT_SPECIFIC | 1);
        _ = try r.optional(der.CONTEXT_SPECIFIC | 2);
        if (try r.optional(der.CONTEXT_SPECIFIC | der.CONSTRUCTED | 3)) |ext| {
            if (version != 3) return error.Malformed;
            var er = ext.reader();
            try cert.parseExtensions(try er.expect(der.SEQUENCE));
            if (!er.atEnd()) return error.Malformed;
        }
        if (!r.atEnd()) return error.Malformed;
        return cert;
    }

    fn parseExtensions(self: *Certificate, exts: Element) DerError!void {
        var seen: u8 = 0;
        var r = exts.reader();
        while (!r.atEnd()) {
            // Extension ::= SEQUENCE { extnID OBJECT IDENTIFIER, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }
            var er = (try r.expect(der.SEQUENCE)).reader();
            const oid = (try er.expect(der.OID)).content;
            const critical = if (er.peekTag() == der.BOOLEAN) try er.boolean() else false;
            const value = (try er.expect(der.OCTET_STRING)).content;
            if (!er.atEnd()) return error.Malformed;

            var vr = Reader.init(value);
            const bit: u8 = if (std.mem.eql(u8, oid, OID_BASIC_CONSTRAINTS)) blk: {
                self.has_basic_constraints = true;
                self.basic_constraints_critical = critical;
                var br = (try vr.expect(der.SEQUENCE)).reader();
                if (br.peekTag() == der.BOOLEAN) self.is_ca = try br.boolean();
                if (!br.atEnd()) {
                    self.path_len = try br.int();
                }
                if (!br.atEnd()) return error.Malformed;
                break :blk 1;
            } else if (std.mem.eql(u8, oid, OID_KEY_USAGE)) blk: {
                const bits = try vr.expect(der.BIT_STRING);
                if (bits.content.len < 2) return error.Malformed;
                self.has_key_usage = true;
                self.key_usage = bits.content[1];
                if (bits.content.len > 2) self.key_usage |= @as(u16, bits.content[2]) << 8;
                break :blk 2;
            } else if (std.mem.eql(u8, oid, OID_EXT_KEY_USAGE)) blk: {
                const seq = try vr.expect(der.SEQUENCE);
                if (seq.content.len == 0) return error.Malformed;
                var or_ = seq.reader();
                while (!or_.atEnd()) _ = try or_.expect(der.OID);
                self.ext_key_usage = seq.content;
                break :blk 4;
            } else if (std.mem.eql(u8, oid, OID_SUBJECT_KEY_ID)) blk: {
                self.subject_key_id = (try vr.expect(der.OCTET_STRING)).content;
                self.subject_key_id_critical = critical;
                break :blk 8;
            } else if (std.mem.eql(u8, oid, OID_AUTHORITY_KEY_ID)) blk: {
                var ar = (try vr.expect(der.SEQUENCE)).reader();
                if (try ar.optional(der.CONTEXT_SPECIFIC | 0)) |id| self.authority_key_id = id.content;
                self.authority_key_id_critical = critical;
                break :blk 16;
            } else if (std.mem.eql(u8, oid, OID_SUBJECT_ALT_NAME)) blk: {
                self.subject_alt_names = (try vr.expect(der.SEQUENCE)).content;
                break :blk 32;
            } else if (std.mem.eql(u8, oid, OID_CERT_POLICIES) or std.mem.eql(u8, oid, OID_NS_CERT_TYPE)) {
                continue;
            } else {
                // mbedTLS rejects the certificates with a critical extension that it does not know
                if (critical) return error.Malformed;
                continue;
            };
            if (!vr.atEnd() or seen & bit != 0) return error.Malformed;
            seen |= bit;
        }
    }

    pub fn hasExtKeyUsage(self: *const Certificate, oid: []const u8) bool {
        var r = Reader.init(self.ext_key_usage);
        while (!r.atEnd()) {
            const e = r.next() catch return false;
            if (std.mem.eql(u8, e.content, oid)) return true;
        }
        return false;
    }

    /// Whether the certificate has a key usage extension that allows the usage.
    pub fn hasKeyUsage(self: *const Certificate, usage: u16) bool {
        return self.has_key_usage and self.key_usage & usage == usage;
    }

    /// Whether the validity period covers a period.
    pub fn covers(self: *const Certificate, not_before: i64, not_after: i64) bool {
        return self.not_before <= not_before and not_after <= self.not_after;
    }

    /// Whether the authority key ID is absent or the same as the subject key ID, as in a self-signed certificate.
    fn hasOwnOrNoAuthorityKeyId(self: *const Certificate) bool {
        return self.authority_key_id.len == 0 or std.mem.eql(u8, self.authority_key_id, self.subject_key_id);
    }

    /// Classifies the certificate by its extended key usages and its key usages, and checks it against the rules of
    /// its type (`scion_cert_classify`). `.invalid` if it breaks a rule.
    pub fn classify(self: *const Certificate) CertType {
        const ty: CertType = if (self.hasExtKeyUsage(OID_SCION_KP_SENSITIVE))
            .sensitive
        else if (self.hasExtKeyUsage(OID_SCION_KP_REGULAR))
            .regular
        else if (self.hasExtKeyUsage(OID_SCION_KP_ROOT))
            .root
        else if (self.hasKeyUsage(KU_KEY_CERT_SIGN))
            .ca
        else if (self.hasKeyUsage(KU_DIGITAL_SIGNATURE))
            .as
        else
            return .invalid;
        return if (self.isValid(ty)) ty else .invalid;
    }

    // The rules for all certificates
    fn isValidGeneral(self: *const Certificate) bool {
        return self.version == 3 and self.serial.len > 0 and self.subject_key_id.len > 0 and
            !self.subject_key_id_critical and !self.authority_key_id_critical;
    }

    // The rules for root and CA certificates
    fn isValidCaCommon(self: *const Certificate, path_len: i32) bool {
        return self.hasKeyUsage(KU_KEY_CERT_SIGN) and !self.hasKeyUsage(KU_DIGITAL_SIGNATURE) and
            !self.hasExtKeyUsage(OID_CLIENT_AUTH) and !self.hasExtKeyUsage(OID_SERVER_AUTH) and
            self.has_basic_constraints and self.basic_constraints_critical and self.is_ca and self.path_len == path_len and
            hasIa(self.subject) and hasIa(self.issuer);
    }

    // The rules for sensitive and regular voting certificates
    fn isValidVotingCommon(self: *const Certificate) bool {
        return self.hasOwnOrNoAuthorityKeyId() and !self.hasKeyUsage(KU_KEY_CERT_SIGN) and
            !self.hasKeyUsage(KU_DIGITAL_SIGNATURE) and self.hasExtKeyUsage(OID_TIME_STAMPING) and
            !self.hasExtKeyUsage(OID_CLIENT_AUTH) and !self.hasExtKeyUsage(OID_SERVER_AUTH) and
            !(self.has_basic_constraints and self.is_ca) and hasValidOrNoIa(self.subject) and hasValidOrNoIa(self.issuer);
    }

    fn isValid(self: *const Certificate, ty: CertType) bool {
        if (!self.isValidGeneral()) return false;
        return switch (ty) {
            .sensitive => self.isValidVotingCommon() and !self.hasExtKeyUsage(OID_SCION_KP_REGULAR),
            .regular => self.isValidVotingCommon() and !self.hasExtKeyUsage(OID_SCION_KP_SENSITIVE),
            .root => self.isValidCaCommon(1) and self.hasOwnOrNoAuthorityKeyId(),
            .ca => self.isValidCaCommon(0) and self.authority_key_id.len > 0,
            .as => self.hasKeyUsage(KU_DIGITAL_SIGNATURE) and !self.hasKeyUsage(KU_KEY_CERT_SIGN) and
                !(self.has_basic_constraints and self.is_ca) and hasIa(self.subject) and hasIa(self.issuer) and
                self.authority_key_id.len > 0 and self.hasExtKeyUsage(OID_TIME_STAMPING),
            .invalid => false,
        };
    }

    /// Whether the issuer signed this certificate: the names match and the signature verifies with its key.
    pub fn isSignedBy(self: *const Certificate, issuer: *const Certificate) bool {
        if (!std.mem.eql(u8, self.issuer, issuer.subject)) return false;
        verifySignature(issuer.public_key, self.sig_alg, &.{self.tbs}, self.signature) catch return false;
        return true;
    }
};

fn sigAlgOf(oid: []const u8) ?HashAlg {
    if (std.mem.eql(u8, oid, OID_ECDSA_SHA256)) return .sha256;
    if (std.mem.eql(u8, oid, OID_ECDSA_SHA384)) return .sha384;
    if (std.mem.eql(u8, oid, OID_ECDSA_SHA512)) return .sha512;
    return null;
}

/// The hash algorithm of an ECDSA signature algorithm OID (`ecdsa` true) or of a digest algorithm OID.
pub fn hashAlgOf(oid: []const u8, ecdsa: bool) ?HashAlg {
    if (ecdsa) return sigAlgOf(oid);
    if (std.mem.eql(u8, oid, OID_SHA256)) return .sha256;
    if (std.mem.eql(u8, oid, OID_SHA384)) return .sha384;
    if (std.mem.eql(u8, oid, OID_SHA512)) return .sha512;
    return null;
}

// SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
fn parsePublicKey(spki: Element) DerError!PublicKey {
    var r = spki.reader();
    const alg = try r.algorithm();
    const key = try r.expect(der.BIT_STRING);
    if (!r.atEnd() or key.content.len < 2 or key.content[0] != 0) return error.Malformed;
    if (!std.mem.eql(u8, alg.oid, OID_EC_PUBLIC_KEY)) return error.Malformed;
    const params = alg.params orelse return error.Malformed;
    if (params.tag != der.OID) return error.Malformed;
    const point = key.content[1..];
    if (std.mem.eql(u8, params.content, OID_P256)) return .{ .p256 = try parsePoint(P256, point) };
    if (std.mem.eql(u8, params.content, OID_P384)) return .{ .p384 = try parsePoint(P384, point) };
    return error.Malformed;
}

fn PointOf(comptime Curve: type) type {
    return @FieldType(PublicKey, if (Curve == P256) "p256" else "p384");
}

// A point of a curve from its SEC1 encoding, on the ESP32 the encoding itself (uncompressed only)
fn parsePoint(comptime Curve: type, point: []const u8) DerError!PointOf(Curve) {
    if (sys.is_espidf) {
        const len = 1 + 2 * Curve.Fe.encoded_length;
        if (point.len != len or point[0] != 0x04) return error.Malformed;
        return point[0..len].*;
    }
    return Curve.fromSec1(point) catch error.Malformed;
}

/// Finds the ISD-AS in a distinguished name. It must be in its canonical form and must not be a wildcard.
/// Null if the name has none, `error.Malformed` if it is invalid.
pub fn findIa(name: []const u8) DerError!?Ia {
    var name_reader = Reader.init(name);
    var nr = (try name_reader.next()).reader();
    while (!nr.atEnd()) {
        var set = (try nr.expect(der.SET)).reader();
        while (!set.atEnd()) {
            var atv = (try set.expect(der.SEQUENCE)).reader();
            const oid = (try atv.expect(der.OID)).content;
            const value = (try atv.next()).content;
            if (!std.mem.eql(u8, oid, OID_SCION_IA)) continue;
            const ia = Ia.parse(value) catch return error.Malformed;
            if (ia.isWildcard()) return error.Malformed;
            var canonical: [32]u8 = undefined;
            var w: std.Io.Writer = .fixed(&canonical);
            w.print("{f}", .{ia}) catch return error.Malformed;
            if (!std.mem.eql(u8, w.buffered(), value)) return error.Malformed;
            return ia;
        }
    }
    return null;
}

fn hasIa(name: []const u8) bool {
    const ia = findIa(name) catch return false;
    return ia != null;
}

fn hasValidOrNoIa(name: []const u8) bool {
    _ = findIa(name) catch return false;
    return true;
}

pub const SignatureError = error{SignatureInvalid};

// The r and s of a DER encoded ECDSA signature (Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }), as big endian
// numbers of the length of the scalars of the curve.
fn parseSignature(comptime len: usize, signature: []const u8) SignatureError![2][len]u8 {
    var outer = Reader.init(signature);
    var r = (outer.expect(der.SEQUENCE) catch return error.SignatureInvalid).reader();
    if (!outer.atEnd()) return error.SignatureInvalid;
    var out: [2][len]u8 = undefined;
    for (&out) |*v| {
        var c = (r.expect(der.INTEGER) catch return error.SignatureInvalid).content;
        if (c.len == 0 or c[0] & 0x80 != 0) return error.SignatureInvalid;
        while (c.len > 1 and c[0] == 0) c = c[1..];
        if (c.len > len) return error.SignatureInvalid;
        v.* = @splat(0);
        @memcpy(v[len - c.len ..], c);
    }
    if (!r.atEnd()) return error.SignatureInvalid;
    return out;
}

// Verifies an ECDSA signature of a digest with a key of a curve, as `std.crypto.sign.ecdsa` does, with one instance of
// the code per curve whatever the hash function is (the code of the curves is large on a microcontroller).
fn verifyDigest(comptime Curve: type, key: Curve, digest_bytes: []const u8, signature: []const u8) SignatureError!void {
    const Scalar = Curve.scalar.Scalar;
    const ht = Curve.scalar.encoded_length;
    const rs = try parseSignature(ht, signature);
    const r = Scalar.fromBytes(rs[0], .big) catch return error.SignatureInvalid;
    const s = Scalar.fromBytes(rs[1], .big) catch return error.SignatureInvalid;
    if (r.isZero() or s.isZero()) return error.SignatureInvalid;
    key.rejectIdentity() catch return error.SignatureInvalid;

    // The leftmost bits of the digest, as many as the order of the curve has
    var h: [ht]u8 = @splat(0);
    if (digest_bytes.len >= ht) h = digest_bytes[0..ht].* else @memcpy(h[ht - digest_bytes.len ..], digest_bytes);
    const z = if (ht >= 48) blk: {
        var xs: [64]u8 = @splat(0);
        @memcpy(xs[xs.len - ht ..], &h);
        break :blk Scalar.fromBytes64(xs, .big);
    } else blk: {
        var xs: [48]u8 = @splat(0);
        @memcpy(xs[xs.len - ht ..], &h);
        break :blk Scalar.fromBytes48(xs, .big);
    };
    if (z.isZero()) return error.SignatureInvalid;

    const s_inv = s.invert();
    const v1 = z.mul(s_inv).toBytes(.little);
    const v2 = r.mul(s_inv).toBytes(.little);
    const v = Curve.mulDoubleBasePublic(Curve.basePoint, v1, key, v2, .little) catch return error.SignatureInvalid;

    const Fe = Curve.Fe;
    const n = Curve.scalar.field_order;
    const r_fe = Fe.fromBytes(r.toBytes(.little), .little) catch unreachable;
    if (v.x.equivalent(r_fe.mul(v.z))) return;
    if (r_fe.toInt() < Fe.field_order - n) {
        const n_fe = comptime Fe.fromInt(n) catch unreachable;
        if (v.x.equivalent(r_fe.add(n_fe).mul(v.z))) return;
    }
    return error.SignatureInvalid;
}

/// Verifies an ECDSA signature (DER) over the concatenation of the parts with a public key.
pub fn verifySignature(key: PublicKey, hash_alg: HashAlg, parts: []const []const u8, signature: []const u8) SignatureError!void {
    var buf: [64]u8 = undefined;
    const d = digest(hash_alg, parts, &buf) catch return error.SignatureInvalid;
    if (sys.is_espidf) return switch (key) {
        .p256 => |k| verifyDigestIdf(32, &k, hash_alg, d, signature),
        .p384 => |k| verifyDigestIdf(48, &k, hash_alg, d, signature),
    };
    return switch (key) {
        .p256 => |k| verifyDigest(P256, k, d, signature),
        .p384 => |k| verifyDigest(P384, k, d, signature),
    };
}

// Verifies an ECDSA signature of a digest with the uncompressed point of a key, whose scalars have len bytes, with the
// mbedTLS of ESP-IDF
fn verifyDigestIdf(
    comptime len: usize,
    key: []const u8,
    hash_alg: HashAlg,
    digest_bytes: []const u8,
    signature: []const u8,
) SignatureError!void {
    const rs = try parseSignature(len, signature);
    const raw = rs[0] ++ rs[1];
    const alg = @intFromEnum(hash_alg);
    const d = digest_bytes;
    const rc = sys.idf_crypto.scion_crypto_ecdsa_verify(len * 8, alg, key.ptr, key.len, d.ptr, d.len, &raw, raw.len);
    if (rc != 0) return error.SignatureInvalid;
}

pub const DigestError = error{HashFailed};

/// A hash of one of the hash algorithms, over several parts (at most 4 on the ESP32). It fails only on the ESP32, if
/// mbedTLS fails (no memory for the context of the SHA accelerator).
pub fn digest(alg: HashAlg, parts: []const []const u8, out: *[64]u8) DigestError![]const u8 {
    if (sys.is_espidf) {
        var idf_parts: [4]sys.idf_crypto.Part = undefined;
        std.debug.assert(parts.len <= idf_parts.len);
        for (parts, idf_parts[0..parts.len]) |p, *ip| ip.* = .{ .ptr = p.ptr, .len = p.len };
        const n = sys.idf_crypto.scion_crypto_hash(@intFromEnum(alg), &idf_parts, parts.len, out);
        if (n < 0) return error.HashFailed;
        return out[0..@intCast(n)];
    }
    switch (alg) {
        inline else => |a| {
            const H = switch (a) {
                .sha256 => Sha256,
                .sha384 => Sha384,
                .sha512 => Sha512,
            };
            var h = H.init(.{});
            for (parts) |p| h.update(p);
            h.final(out[0..H.digest_length]);
            return out[0..H.digest_length];
        },
    }
}
