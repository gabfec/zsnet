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

//! The TRCs (trust root configurations) of the control-plane PKI of SCION (csnet: lib/control_plane/pki/trc.c): a TRC
//! is a CMS signed message (RFC 5652) whose payload lists the root certificates of an ISD and its voters.
//! https://docs.scion.org/en/latest/cryptography/trc.html

const std = @import("std");
const sys = @import("../../sys.zig");
const Error = @import("../../error.zig").Error;
const der = @import("der.zig");
const Reader = der.Reader;
const cert = @import("cert.zig");
const Certificate = cert.Certificate;
const CertType = cert.CertType;

const gpa = sys.allocator;

// The OIDs of the content types of CMS, see RFC 5652
const OID_CMS_DATA = der.oid("1.2.840.113549.1.7.1");
const OID_CMS_SIGNED_DATA = der.oid("1.2.840.113549.1.7.2");
// The OID of the message digest attribute of a CMS signer info, see RFC 5652
const OID_PKCS9_MESSAGE_DIGEST = der.oid("1.2.840.113549.1.9.4");

/// The largest number of certificates of a TRC that is read.
const MAX_CERTS = 64;

/// A TRC of an ISD. It holds the root certificates that the certificate chains of the ASes of the ISD are verified
/// against. Owns its encoding, which the root certificates point into.
pub const Trc = struct {
    isd: u16,
    base: u64,
    serial: u64,
    not_before: i64,
    not_after: i64,
    /// The time in seconds after not_before during which the previous TRC is still valid, 0 for a base TRC.
    grace_period: u32,
    no_trust_reset: bool,
    quorum: u8,
    roots: []Certificate,
    /// The encoding of the TRC.
    der: []u8,

    /// Parses a TRC from its DER encoding (copied). The signatures of the TRC are not verified, so the TRC must come
    /// from a trusted source. `error.TrcInvalid` if it is malformed or breaks a rule of the PKI.
    pub fn parse(buf: []const u8) Error!Trc {
        const copy = try gpa.dupe(u8, buf);
        errdefer gpa.free(copy);
        var trc: Trc = undefined;
        trc.der = copy;
        var contents: Contents = undefined;
        parseSigned(copy, &trc, &contents) catch return error.TrcInvalid;

        // Read the certificates, keep the roots and check the rules for the certificates of a TRC
        const all = try parseCertificates(contents.certs);
        defer gpa.free(all);
        var num_sensitive: usize = 0;
        var num_regular: usize = 0;
        var num_roots: usize = 0;
        for (all, 0..) |*c, i| {
            // The certificates are for the ISD of the TRC and are valid for as long as the TRC
            const ia = cert.findIa(c.subject) catch return error.TrcInvalid;
            if (ia) |found| {
                if (found.isd() != trc.isd) return error.TrcInvalid;
            }
            if (!c.covers(trc.not_before, trc.not_after)) return error.TrcInvalid;

            const ty = c.classify();
            switch (ty) {
                .sensitive => num_sensitive += 1,
                .regular => num_regular += 1,
                .root => num_roots += 1,
                else => return error.TrcInvalid,
            }

            // A certificate is identified by its issuer and serial number, and among the certificates of its type by
            // its subject
            for (all[i + 1 ..]) |*other| {
                if ((std.mem.eql(u8, c.issuer, other.issuer) and std.mem.eql(u8, c.serial, other.serial)) or
                    (std.mem.eql(u8, c.subject, other.subject) and other.classify() == ty)) return error.TrcInvalid;
            }
        }
        if (num_sensitive < trc.quorum or num_regular < trc.quorum) return error.TrcInvalid;

        const roots = try gpa.alloc(Certificate, num_roots);
        var n: usize = 0;
        for (all) |c| {
            if (c.classify() == .root) {
                roots[n] = c;
                n += 1;
            }
        }
        trc.roots = roots;
        return trc;
    }

    pub fn deinit(self: *Trc) void {
        gpa.free(self.roots);
        gpa.free(self.der);
        self.* = undefined;
    }

    /// Verifies that the TRC is an update of its predecessor: it follows the rules of a regular or a sensitive update,
    /// and the voters of the predecessor voted for it with their signatures. `error.TrcInvalid` if it is not.
    pub fn verifyUpdate(self: *const Trc, predecessor: *const Trc) Error!void {
        if (self.isd != predecessor.isd or self.base != predecessor.base or self.serial != predecessor.serial + 1 or
            self.no_trust_reset != predecessor.no_trust_reset) return error.TrcInvalid;

        var next: UpdatePart = .{};
        defer next.deinit();
        try next.parse(self);
        var pred: UpdatePart = .{};
        defer pred.deinit();
        try pred.parse(predecessor);

        if (next.num_votes < predecessor.quorum) return error.TrcInvalid;

        // The votes of a regular update are cast by regular voters, the ones of a sensitive update by sensitive voters
        const first_vote = next.votes[0];
        const is_regular = first_vote < pred.certs.len and pred.certs[first_vote].classify() == .regular;
        const voter_type: CertType = if (is_regular) .regular else .sensitive;

        if (is_regular) try verifyRegularUpdate(&next, &pred, self, predecessor);

        for (next.votes[0..next.num_votes]) |vote| {
            if (vote >= pred.certs.len) return error.TrcInvalid;
            const voter = &pred.certs[vote];
            if (voter.classify() != voter_type) return error.TrcInvalid;
            try verifySignedBy(&next.contents, voter);
        }

        // The voters that the predecessor does not have prove that they hold their keys
        for (next.certs) |*c| {
            const ty = c.classify();
            if (ty != .sensitive and ty != .regular) continue;
            if (findBySubject(pred.certs, ty, c)) |i| {
                if (std.mem.eql(u8, c.raw, pred.certs[i].raw)) continue;
            }
            try verifySignedBy(&next.contents, c);
        }
    }
};

// The parts of a TRC that a TRC update is verified with, which point into the encoding of the TRC
const Contents = struct {
    // The payload, which the signatures of the TRC sign
    payload: []const u8,
    // The content of the votes, a sequence of integers
    votes: []const u8,
    // The core ASes and the authoritative ASes, with their tags and lengths
    core_ases: []const u8,
    authoritative_ases: []const u8,
    // The content of the certificates, a sequence of certificates
    certs: []const u8,
    // The content of the signer infos, a set of signer infos
    signer_infos: []const u8,
};

// Reads a TRC, a CMS signed message, see RFC 5652
fn parseSigned(buf: []const u8, trc: *Trc, contents: *Contents) der.DerError!void {
    // ContentInfo ::= SEQUENCE { contentType OBJECT IDENTIFIER, content [0] EXPLICIT SignedData }
    var outer = Reader.init(buf);
    var ci = (try outer.expect(der.SEQUENCE)).reader();
    if (!outer.atEnd()) return error.Malformed;
    if (!std.mem.eql(u8, (try ci.expect(der.OID)).content, OID_CMS_SIGNED_DATA)) return error.Malformed;
    var content = (try ci.expect(der.CONTEXT_SPECIFIC | der.CONSTRUCTED | 0)).reader();

    // SignedData ::= SEQUENCE { version INTEGER, digestAlgorithms SET, encapContentInfo EncapsulatedContentInfo,
    // certificates [0] IMPLICIT OPTIONAL, crls [1] IMPLICIT OPTIONAL, signerInfos SET OF SignerInfo }
    var sd = (try content.expect(der.SEQUENCE)).reader();
    if (try sd.int() != 1) return error.Malformed;
    _ = try sd.next();

    // EncapsulatedContentInfo ::= SEQUENCE { eContentType OBJECT IDENTIFIER, eContent [0] EXPLICIT OCTET STRING }
    var eci = (try sd.expect(der.SEQUENCE)).reader();
    if (!std.mem.eql(u8, (try eci.expect(der.OID)).content, OID_CMS_DATA)) return error.Malformed;
    var econtent = (try eci.expect(der.CONTEXT_SPECIFIC | der.CONSTRUCTED | 0)).reader();
    contents.payload = (try econtent.expect(der.OCTET_STRING)).content;

    // The certificates and CRLs of the signed message are not used, the certificates are in the payload
    while (sd.peekTag()) |tag| {
        if (tag != der.CONTEXT_SPECIFIC | der.CONSTRUCTED | 0 and tag != der.CONTEXT_SPECIFIC | der.CONSTRUCTED | 1) break;
        _ = try sd.next();
    }
    contents.signer_infos = (try sd.expect(der.SET)).content;

    try parsePayload(contents.payload, trc, contents);
}

// Reads the payload of a TRC, see https://docs.scion.org/en/latest/cryptography/trc.html#trc-format
fn parsePayload(buf: []const u8, trc: *Trc, contents: *Contents) der.DerError!void {
    var outer = Reader.init(buf);
    var p = (try outer.expect(der.SEQUENCE)).reader();
    if (!outer.atEnd()) return error.Malformed;
    if (try p.int() != 0) return error.Malformed;

    // iD ::= SEQUENCE { iSD INTEGER, serialNumber INTEGER, baseNumber INTEGER }
    var id = (try p.expect(der.SEQUENCE)).reader();
    const isd = try id.int();
    const serial = try id.int();
    const base = try id.int();
    if (isd < 1 or isd > std.math.maxInt(u16) or base < 1 or serial < base) return error.Malformed;
    trc.isd = @intCast(isd);
    trc.serial = @intCast(serial);
    trc.base = @intCast(base);

    // validity ::= SEQUENCE { notBefore GeneralizedTime, notAfter GeneralizedTime }
    var validity = (try p.expect(der.SEQUENCE)).reader();
    const not_before = try validity.expect(der.GENERALIZED_TIME);
    const not_after = try validity.expect(der.GENERALIZED_TIME);
    trc.not_before = try der.timeOf(not_before);
    trc.not_after = try der.timeOf(not_after);
    if (trc.not_after <= trc.not_before) return error.Malformed;

    const grace_period = try p.int();
    trc.grace_period = @intCast(grace_period);
    trc.no_trust_reset = try p.boolean();

    // votes ::= SEQUENCE OF INTEGER
    contents.votes = (try p.expect(der.SEQUENCE)).content;

    // A base TRC has no predecessor to vote on or to stay valid after it
    if (trc.base == trc.serial and (trc.grace_period != 0 or contents.votes.len != 0)) return error.Malformed;

    const quorum = try p.int();
    if (quorum < 1 or quorum > std.math.maxInt(u8)) return error.Malformed;
    trc.quorum = @intCast(quorum);

    // coreASes and authoritativeASes, followed by the description
    contents.core_ases = (try p.next()).raw;
    contents.authoritative_ases = (try p.next()).raw;
    _ = try p.next();

    // certificates ::= SEQUENCE OF Certificate
    contents.certs = (try p.expect(der.SEQUENCE)).content;
    if (!p.atEnd()) return error.Malformed;
}

// Parses a sequence of certificates, in their order, into a slice allocated with `sys.allocator` (a certificate is
// too large to keep many on the stack of a microcontroller)
fn parseCertificates(buf: []const u8) Error![]Certificate {
    var certs: std.ArrayList(Certificate) = .empty;
    errdefer certs.deinit(gpa);
    var r = Reader.init(buf);
    while (!r.atEnd()) {
        if (certs.items.len == MAX_CERTS) return error.TrcInvalid;
        const e = r.next() catch return error.TrcInvalid;
        try certs.append(gpa, Certificate.parse(e.raw) catch return error.TrcInvalid);
    }
    return certs.toOwnedSlice(gpa);
}

// A signer info of a CMS signed message, see RFC 5652, section 5.3
const SignerInfo = struct {
    // The signer is identified by the issuer and serial number of its certificate (version 1) or by its subject key ID
    // (version 3)
    version: i32,
    issuer: []const u8 = &.{},
    serial: []const u8 = &.{},
    subject_key_id: []const u8 = &.{},
    digest_algorithm: []const u8,
    // The signed attributes, with their tag and length, and the message digest among them
    signed_attrs: []const u8,
    message_digest: []const u8,
    signature_algorithm: []const u8,
    signature: []const u8,

    // SignerInfo ::= SEQUENCE { version CMSVersion, sid SignerIdentifier, digestAlgorithm DigestAlgorithmIdentifier,
    // signedAttrs [0] IMPLICIT SignedAttributes, signatureAlgorithm SignatureAlgorithmIdentifier,
    // signature SignatureValue, unsignedAttrs [1] IMPLICIT UnsignedAttributes OPTIONAL }
    fn parse(r: *Reader) der.DerError!SignerInfo {
        var sr = (try r.expect(der.SEQUENCE)).reader();
        var si: SignerInfo = undefined;
        si.version = try sr.int();
        si.issuer = &.{};
        si.serial = &.{};
        si.subject_key_id = &.{};
        if (si.version == 1) {
            // IssuerAndSerialNumber ::= SEQUENCE { issuer Name, serialNumber CertificateSerialNumber }
            var sid = (try sr.expect(der.SEQUENCE)).reader();
            si.issuer = (try sid.next()).raw;
            si.serial = (try sid.expect(der.INTEGER)).content;
            if (!sid.atEnd()) return error.Malformed;
        } else if (si.version == 3) {
            // SubjectKeyIdentifier [0] IMPLICIT OCTET STRING
            si.subject_key_id = (try sr.expect(der.CONTEXT_SPECIFIC | 0)).content;
        } else {
            return error.Malformed;
        }

        si.digest_algorithm = (try sr.algorithm()).oid;

        // The signature signs the signed attributes, which hold the message digest of the content
        const attrs = try sr.expect(der.CONTEXT_SPECIFIC | der.CONSTRUCTED | 0);
        si.signed_attrs = attrs.raw;
        si.message_digest = try findMessageDigest(attrs.content);

        si.signature_algorithm = (try sr.algorithm()).oid;
        si.signature = (try sr.expect(der.OCTET_STRING)).content;
        // The unsigned attributes are not used
        return si;
    }

    fn isSigner(self: *const SignerInfo, c: *const Certificate) bool {
        if (self.version == 1) return std.mem.eql(u8, self.issuer, c.issuer) and std.mem.eql(u8, self.serial, c.serial);
        return std.mem.eql(u8, self.subject_key_id, c.subject_key_id);
    }

    // Verifies the signature over a payload with the key of a certificate
    fn verify(self: *const SignerInfo, c: *const Certificate, payload: []const u8) Error!void {
        const digest_alg = cert.hashAlgOf(self.digest_algorithm, false) orelse return error.TrcInvalid;
        const signature_alg = cert.hashAlgOf(self.signature_algorithm, true) orelse return error.TrcInvalid;

        var digest_buf: [64]u8 = undefined;
        const digest = cert.digest(digest_alg, &.{payload}, &digest_buf) catch return error.TrcInvalid;
        if (!std.mem.eql(u8, digest, self.message_digest)) return error.TrcInvalid;

        // The signed attributes are signed with the tag of a SET instead of their implicit tag
        const set_tag = [_]u8{der.SET};
        cert.verifySignature(c.public_key, signature_alg, &.{ &set_tag, self.signed_attrs[1..] }, self.signature) catch return error.TrcInvalid;
    }
};

// Finds the message digest attribute among the signed attributes, of which there must be exactly one
fn findMessageDigest(attrs: []const u8) der.DerError![]const u8 {
    var found: ?[]const u8 = null;
    var r = Reader.init(attrs);
    while (!r.atEnd()) {
        // Attribute ::= SEQUENCE { attrType OBJECT IDENTIFIER, attrValues SET OF AttributeValue }
        var ar = (try r.expect(der.SEQUENCE)).reader();
        const oid = (try ar.expect(der.OID)).content;
        if (!std.mem.eql(u8, oid, OID_PKCS9_MESSAGE_DIGEST)) continue;
        if (found != null) return error.Malformed;
        var values = (try ar.expect(der.SET)).reader();
        found = (try values.expect(der.OCTET_STRING)).content;
        if (!values.atEnd() or !ar.atEnd()) return error.Malformed;
    }
    return found orelse error.Malformed;
}

// Verifies that a certificate signed a TRC: a signer info of the TRC is of the certificate, and all of them verify
fn verifySignedBy(contents: *const Contents, c: *const Certificate) Error!void {
    var signed_by = false;
    var r = Reader.init(contents.signer_infos);
    while (!r.atEnd()) {
        const si = SignerInfo.parse(&r) catch return error.TrcInvalid;
        if (!si.isSigner(c)) continue;
        try si.verify(c, contents.payload);
        signed_by = true;
    }
    if (!signed_by) return error.TrcInvalid;
}

// The parsed parts of a TRC that a TRC update is verified with
const UpdatePart = struct {
    contents: Contents = undefined,
    certs: []Certificate = &.{},
    // The indices of the certificates of the predecessor that voted for the TRC
    votes: [MAX_CERTS]usize = undefined,
    num_votes: usize = 0,

    fn deinit(self: *UpdatePart) void {
        gpa.free(self.certs);
    }

    fn parse(self: *UpdatePart, trc: *const Trc) Error!void {
        // The parts of the TRC that it does not keep are read from its encoding again, which was parsed before
        var parsed: Trc = undefined;
        parseSigned(trc.der, &parsed, &self.contents) catch return error.TrcInvalid;
        self.certs = try parseCertificates(self.contents.certs);

        // votes ::= SEQUENCE OF INTEGER, each the index of a certificate in the predecessor
        self.num_votes = 0;
        var r = Reader.init(self.contents.votes);
        while (!r.atEnd()) {
            if (self.num_votes == MAX_CERTS) return error.TrcInvalid;
            const vote: usize = @intCast(r.int() catch return error.TrcInvalid);
            for (self.votes[0..self.num_votes]) |v| {
                if (v == vote) return error.TrcInvalid;
            }
            self.votes[self.num_votes] = vote;
            self.num_votes += 1;
        }
    }
};

fn countCerts(certs: []const Certificate, ty: CertType) usize {
    var count: usize = 0;
    for (certs) |*c| count += @intFromBool(c.classify() == ty);
    return count;
}

// Finds the certificate of a type with the subject of a certificate
fn findBySubject(certs: []const Certificate, ty: CertType, c: *const Certificate) ?usize {
    for (certs, 0..) |*other, i| {
        if (std.mem.eql(u8, other.subject, c.subject) and other.classify() == ty) return i;
    }
    return null;
}

// Checks the rules of a regular update: it changes only the certificates of the root and of the regular voters, which
// must vote or acknowledge the update with the certificate of the predecessor, and the votes are cast by regular voters.
fn verifyRegularUpdate(next: *const UpdatePart, pred: *const UpdatePart, trc: *const Trc, predecessor: *const Trc) Error!void {
    if (trc.quorum != predecessor.quorum or !std.mem.eql(u8, next.contents.core_ases, pred.contents.core_ases) or
        !std.mem.eql(u8, next.contents.authoritative_ases, pred.contents.authoritative_ases)) return error.TrcInvalid;

    for ([_]CertType{ .sensitive, .root, .regular }) |ty| {
        if (countCerts(next.certs, ty) != countCerts(pred.certs, ty)) return error.TrcInvalid;
    }

    for (next.certs) |*c| {
        const ty = c.classify();
        const pred_index = findBySubject(pred.certs, ty, c) orelse return error.TrcInvalid;
        const pred_cert = &pred.certs[pred_index];
        if (std.mem.eql(u8, c.raw, pred_cert.raw)) continue;

        switch (ty) {
            .sensitive => return error.TrcInvalid,
            // A changed root certificate acknowledges the update with its certificate of the predecessor
            .root => try verifySignedBy(&next.contents, pred_cert),
            // A changed regular voting certificate votes with its certificate of the predecessor
            else => {
                for (next.votes[0..next.num_votes]) |v| {
                    if (v == pred_index) break;
                } else return error.TrcInvalid;
            },
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Tests (csnet: test_trc.c). The TRC updates come from a test ISD with the core ASes 1-ff00:0:110 and 1-ff00:0:120,
// generated with scion-pki testcrypto and updated with its scenarios: S2 is a regular update that changes the root and
// regular voting certificates, S3 a regular update that changes none, and S4 a sensitive update that changes all of
// them. The other updates are signed and combined with scion-pki trc: S2 without the acknowledgments of the changed root
// certificates, and S4 with the vote of only one of the two sensitive voters that it lists.

const testing = std.testing;
const load = @import("cert_chain.zig").testing_pki.load;

fn loadTrc(comptime name: []const u8) !Trc {
    const buf = load(name);
    defer gpa.free(buf);
    return Trc.parse(buf);
}

test "trc_parse" {
    var trc = try loadTrc("ISD1-B1-S1.trc");
    defer trc.deinit();
    try testing.expectEqual(@as(u16, 1), trc.isd);
    try testing.expectEqual(@as(u64, 1), trc.base);
    try testing.expectEqual(@as(u64, 1), trc.serial);
    try testing.expectEqual(@as(i64, 1794410064), trc.not_before); // 2026-11-11 15:14:24
    try testing.expectEqual(@as(i64, 1833290064), trc.not_after); // 2028-02-04 15:14:24
    try testing.expectEqual(@as(u32, 0), trc.grace_period);
    try testing.expect(!trc.no_trust_reset);
    try testing.expectEqual(@as(u8, 2), trc.quorum);
    // The root certificates of the core ASes 1-ff00:0:110, 1-ff00:0:120 and 1-ff00:0:130
    try testing.expectEqual(@as(usize, 3), trc.roots.len);
}

test "trc_parse_truncated" {
    const buf = load("ISD1-B1-S1.trc");
    defer gpa.free(buf);
    try testing.expectError(error.TrcInvalid, Trc.parse(buf[0 .. buf.len - 1]));
}

test "trc_parse_certificate" {
    const buf = load("ISD1-ASff00_0_133.as.crt");
    defer gpa.free(buf);
    try testing.expectError(error.TrcInvalid, Trc.parse(buf));
}

test "trc_verify_update_regular" {
    var s1 = try loadTrc("updates/ISD1-B1-S1.trc");
    defer s1.deinit();
    var s2 = try loadTrc("updates/ISD1-B1-S2.trc");
    defer s2.deinit();
    var s3 = try loadTrc("updates/ISD1-B1-S3.trc");
    defer s3.deinit();
    try s2.verifyUpdate(&s1);
    try s3.verifyUpdate(&s2);
}

test "trc_verify_update_sensitive" {
    var s3 = try loadTrc("updates/ISD1-B1-S3.trc");
    defer s3.deinit();
    var s4 = try loadTrc("updates/ISD1-B1-S4.trc");
    defer s4.deinit();
    try s4.verifyUpdate(&s3);
}

test "trc_verify_update_not_successor" {
    var s1 = try loadTrc("updates/ISD1-B1-S1.trc");
    defer s1.deinit();
    var s2 = try loadTrc("updates/ISD1-B1-S2.trc");
    defer s2.deinit();
    var s3 = try loadTrc("updates/ISD1-B1-S3.trc");
    defer s3.deinit();
    var other_isd = try loadTrc("ISD2-B1-S1.trc");
    defer other_isd.deinit();
    try testing.expectError(error.TrcInvalid, s3.verifyUpdate(&s1));
    try testing.expectError(error.TrcInvalid, s1.verifyUpdate(&s2));
    try testing.expectError(error.TrcInvalid, s2.verifyUpdate(&other_isd));
}

test "trc_verify_update_missing_root_ack" {
    var s1 = try loadTrc("updates/ISD1-B1-S1.trc");
    defer s1.deinit();
    var s2 = try loadTrc("updates/ISD1-B1-S2.no-root-ack.trc");
    defer s2.deinit();
    try testing.expectError(error.TrcInvalid, s2.verifyUpdate(&s1));
}

test "trc_verify_update_missing_vote" {
    var s3 = try loadTrc("updates/ISD1-B1-S3.trc");
    defer s3.deinit();
    var s4 = try loadTrc("updates/ISD1-B1-S4.one-vote.trc");
    defer s4.deinit();
    try testing.expectError(error.TrcInvalid, s4.verifyUpdate(&s3));
}

// The last byte of the TRC is the last byte of the signature of its last signer
test "trc_verify_update_invalid_signature" {
    const buf = load("updates/ISD1-B1-S2.trc");
    defer gpa.free(buf);
    buf[buf.len - 1] ^= 1;
    var s1 = try loadTrc("updates/ISD1-B1-S1.trc");
    defer s1.deinit();
    var s2 = try Trc.parse(buf);
    defer s2.deinit();
    try testing.expectError(error.TrcInvalid, s2.verifyUpdate(&s1));
}
