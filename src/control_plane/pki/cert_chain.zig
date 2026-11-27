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

//! The certificate chains of the ASes in the control-plane PKI of SCION, and the signatures of the control plane
//! (csnet: lib/control_plane/pki/cert_chain.c). https://docs.scion.org/en/latest/cryptography/certificates.html

const std = @import("std");
const sys = @import("../../sys.zig");
const Error = @import("../../error.zig").Error;
const Ia = @import("../../ia.zig").Ia;
const cert = @import("cert.zig");
const Certificate = cert.Certificate;
const Trc = @import("trc.zig").Trc;

const gpa = sys.allocator;

/// The algorithms of the signatures of the control plane, with the values of proto.crypto.v1.SignatureAlgorithm.
pub const SignatureAlgorithm = enum(i32) {
    ecdsa_with_sha256 = 1,
    ecdsa_with_sha384 = 2,
    ecdsa_with_sha512 = 3,
    _,
};

/// The certificate chain of an AS, which the AS signs its messages of the control plane with: the AS certificate,
/// issued by the CA certificate. Owns the encodings of both.
pub const CertChain = struct {
    der: []u8,
    as: Certificate,
    ca: Certificate,
    /// The ISD-AS of the AS certificate.
    ia: Ia,

    /// Parses a certificate chain from the DER encodings of its AS and CA certificates (copied). `error.CertInvalid`
    /// if a certificate is malformed or breaks a rule of the PKI.
    pub fn parse(as_cert: []const u8, ca_cert: []const u8) Error!CertChain {
        const buf = try gpa.alloc(u8, as_cert.len + ca_cert.len);
        errdefer gpa.free(buf);
        @memcpy(buf[0..as_cert.len], as_cert);
        @memcpy(buf[as_cert.len..], ca_cert);

        const as = Certificate.parse(buf[0..as_cert.len]) catch return error.CertInvalid;
        const ca = Certificate.parse(buf[as_cert.len..]) catch return error.CertInvalid;
        if (as.classify() != .as or ca.classify() != .ca or !ca.covers(as.not_before, as.not_after)) return error.CertInvalid;
        const ia = (cert.findIa(as.subject) catch return error.CertInvalid) orelse return error.CertInvalid;
        return .{ .der = buf, .as = as, .ca = ca, .ia = ia };
    }

    pub fn deinit(self: *CertChain) void {
        gpa.free(self.der);
        self.* = undefined;
    }

    /// Verifies the chain against a root certificate of a TRC of the ISD of the chain, at a time: the AS certificate is
    /// issued by the CA certificate, which is issued by a root certificate of the TRC, and all three are valid at the
    /// time (what `mbedtls_x509_crt_verify_with_profile` checks for csnet). `error.CertChainUnverified` if not.
    pub fn verify(self: *const CertChain, trc: *const Trc, now: i64) Error!void {
        if (self.ia.isd() != trc.isd or trc.roots.len == 0) return error.CertChainUnverified;
        if (!isValidAt(&self.as, now) or !isValidAt(&self.ca, now)) return error.CertChainUnverified;
        if (!isIssuer(&self.ca) or !self.as.isSignedBy(&self.ca)) return error.CertChainUnverified;
        for (trc.roots) |*root| {
            if (isIssuer(root) and isValidAt(root, now) and self.ca.isSignedBy(root)) return;
        }
        return error.CertChainUnverified;
    }

    /// Verifies a signature over the concatenation of the parts with the key of the AS certificate.
    /// `error.SignatureInvalid` if it does not match.
    pub fn verifySignature(self: *const CertChain, algorithm: SignatureAlgorithm, parts: []const []const u8, signature: []const u8) Error!void {
        const hash: cert.HashAlg = switch (algorithm) {
            .ecdsa_with_sha256 => .sha256,
            .ecdsa_with_sha384 => .sha384,
            .ecdsa_with_sha512 => .sha512,
            _ => return error.SignatureInvalid,
        };
        cert.verifySignature(self.as.public_key, hash, parts, signature) catch return error.SignatureInvalid;
    }
};

fn isValidAt(c: *const Certificate, now: i64) bool {
    return c.not_before <= now and now <= c.not_after;
}

// A certificate that may issue certificates: a CA (basic constraints) whose key usage, if it has one, allows it.
fn isIssuer(c: *const Certificate) bool {
    return c.has_basic_constraints and c.is_ca and (!c.has_key_usage or c.hasKeyUsage(cert.KU_KEY_CERT_SIGN));
}

// ---------------------------------------------------------------------------------------------------------------
// Tests (csnet: test_cert_chain.c). The fixtures come from the default topology of scion-testnet, generated on
// 2026-11-11 15:14:24: the TRCs of ISD 1 and 2, the certificate chain of 1-ff00:0:133 and a message signed with the
// key of its AS certificate (ECDSA with SHA-256). The AS certificate is valid until 2026-12-09 15:15:24, the other
// certificates and the TRCs until 2028.

pub const testing_pki = struct {
    // 2026-11-20
    pub const VALID_TIME: i64 = 1795132800;
    // 2026-12-10
    pub const EXPIRED_TIME: i64 = 1796860800;
    // 2026-11-11 15:00
    pub const EARLY_TIME: i64 = 1794409200;

    pub fn load(comptime name: []const u8) []u8 {
        return sys.readFile("pki/" ++ name) catch @panic("missing PKI fixture " ++ name);
    }
};

const testing = std.testing;

test "cert_chain_parse" {
    const as = testing_pki.load("ISD1-ASff00_0_133.as.crt");
    defer gpa.free(as);
    const ca = testing_pki.load("ISD1-ASff00_0_133.ca.crt");
    defer gpa.free(ca);
    var chain = try CertChain.parse(as, ca);
    defer chain.deinit();
    try testing.expectEqual(Ia.fromRaw(0x1ff0000000133), chain.ia);
}

test "cert_chain_parse_swapped" {
    const as = testing_pki.load("ISD1-ASff00_0_133.as.crt");
    defer gpa.free(as);
    const ca = testing_pki.load("ISD1-ASff00_0_133.ca.crt");
    defer gpa.free(ca);
    try testing.expectError(error.CertInvalid, CertChain.parse(ca, as));
}

fn loadChain() !CertChain {
    const as = testing_pki.load("ISD1-ASff00_0_133.as.crt");
    defer gpa.free(as);
    const ca = testing_pki.load("ISD1-ASff00_0_133.ca.crt");
    defer gpa.free(ca);
    return CertChain.parse(as, ca);
}

test "cert_chain_verify" {
    const buf = testing_pki.load("ISD1-B1-S1.trc");
    defer gpa.free(buf);
    var trc = try Trc.parse(buf);
    defer trc.deinit();
    var chain = try loadChain();
    defer chain.deinit();

    try chain.verify(&trc, testing_pki.VALID_TIME);
    try testing.expectError(error.CertChainUnverified, chain.verify(&trc, testing_pki.EXPIRED_TIME));
    try testing.expectError(error.CertChainUnverified, chain.verify(&trc, testing_pki.EARLY_TIME));
}

test "cert_chain_verify_other_isd" {
    const buf = testing_pki.load("ISD2-B1-S1.trc");
    defer gpa.free(buf);
    var trc = try Trc.parse(buf);
    defer trc.deinit();
    var chain = try loadChain();
    defer chain.deinit();
    try testing.expectError(error.CertChainUnverified, chain.verify(&trc, testing_pki.VALID_TIME));
}

// The message is signed in two parts, as a signature of the control plane covers the signed message and the data that
// is associated with it.
test "cert_chain_verify_signature" {
    var chain = try loadChain();
    defer chain.deinit();
    const message = testing_pki.load("message");
    defer gpa.free(message);
    const signature = testing_pki.load("message.sig");
    defer gpa.free(signature);
    try chain.verifySignature(.ecdsa_with_sha256, &.{ message[0..5], message[5..] }, signature);
}

test "cert_chain_verify_signature_other_message" {
    var chain = try loadChain();
    defer chain.deinit();
    const message = testing_pki.load("message");
    defer gpa.free(message);
    const signature = testing_pki.load("message.sig");
    defer gpa.free(signature);
    try testing.expectError(error.SignatureInvalid, chain.verifySignature(.ecdsa_with_sha256, &.{message[0 .. message.len - 1]}, signature));
}

test "cert_chain_verify_signature_other_algorithm" {
    var chain = try loadChain();
    defer chain.deinit();
    const message = testing_pki.load("message");
    defer gpa.free(message);
    const signature = testing_pki.load("message.sig");
    defer gpa.free(signature);
    try testing.expectError(error.SignatureInvalid, chain.verifySignature(.ecdsa_with_sha384, &.{message}, signature));
}
