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

//! The QUIC v1 client connection (RFC 9000, 9001 and 9002) with one bidirectional stream, the transport of
//! `scion_quic` (csnet: lib/quic/quic.c, where ngtcp2 does this). It works on datagrams: the caller hands it the
//! received datagrams and sends what `nextDatagram` produces. What it does:
//!
//! * Initial, Handshake and 1-RTT packets with packet and header protection, coalesced packets, packet numbers of
//!   4 bytes, the Initial datagrams of the client padded to 1200 bytes;
//! * ACKs (sent right away), loss detection by packet and time threshold, probe timeouts, retransmission of lost
//!   CRYPTO and STREAM data, and NewReno congestion control;
//! * flow control in both directions (MAX_DATA and MAX_STREAM_DATA), one client-initiated bidirectional stream with
//!   FIN, the idle timeout, CONNECTION_CLOSE in both directions and HANDSHAKE_DONE.
//!
//! What it does not do: Retry, version negotiation, 0-RTT, key updates, connection migration and new connection IDs
//! (the frames are accepted and ignored), streams of the server, ECN.

const std = @import("std");
const sys = @import("../sys.zig");
const crypto = @import("crypto.zig");
const Keys = crypto.Keys;
const tls_mod = @import("tls.zig");
const Tls = tls_mod.Tls;
const Level = tls_mod.Level;
const RangeSet = @import("ranges.zig").RangeSet;

const gpa = sys.allocator;

/// The largest QUIC packet (UDP payload): it fits the MTU of any SCION path.
pub const MAX_UDP_PAYLOAD = 1200;
const CID_LEN = 8;
const INITIAL_DCID_LEN = 8;
const PN_LEN = 4;
/// The flow control windows of the client (small, as embedded devices have little RAM).
pub const STREAM_WINDOW = 64 * 1024;
pub const CONN_WINDOW = 128 * 1024;
/// The first size of the receive ring of the stream, which grows up to STREAM_WINDOW (a power of two, like it).
const RX_MIN = 1024;
const IDLE_TIMEOUT_MS = 300 * 1000;
const NS_PER_MS = std.time.ns_per_ms;
const INITIAL_RTT_NS = 333 * NS_PER_MS;
const GRANULARITY_NS = 1 * NS_PER_MS;
const MAX_ACK_RANGES = 32;
const MIN_CWND = 2 * MAX_UDP_PAYLOAD;
const INITIAL_CWND = 10 * MAX_UDP_PAYLOAD;
/// The packets that arrive before their keys are kept (the 1-RTT packets of the server can overtake its Finished).
const MAX_BUFFERED = 4;

/// The error codes of QUIC.
const NO_ERROR = 0x0;
const INTERNAL_ERROR = 0x1;
const FLOW_CONTROL_ERROR = 0x3;
const STREAM_STATE_ERROR = 0x5;
const FRAME_ENCODING_ERROR = 0x7;
const TRANSPORT_PARAMETER_ERROR = 0x8;
const PROTOCOL_VIOLATION = 0xa;
const APPLICATION_ERROR = 0xc;
const CRYPTO_ERROR = 0x100;

/// Why a connection closed.
pub const CloseReason = enum {
    /// The application closed it.
    local,
    /// The server closed it (CONNECTION_CLOSE), or the connection broke (a protocol error, the idle timeout).
    failed,
};

/// What closed a connection, for the log (`Conn.describeClose`).
pub const CloseDetail = union(enum) {
    /// Still open, or closed by the application.
    none,
    /// The client closed it because of this transport error (a TLS alert is CRYPTO_ERROR + the alert).
    local_error: u64,
    /// The server closed it with this error code (of the transport, or of the application).
    peer_error: struct { code: u64, app: bool },
    /// Nothing came from the server for the idle timeout.
    idle_timeout,
};

const Space = enum(u2) {
    initial = 0,
    handshake = 1,
    application = 2,

    fn level(self: Space) Level {
        return @enumFromInt(@intFromEnum(self));
    }
};

/// What a sent packet carried that has to be sent again if it is lost.
const Frame = union(enum) {
    crypto: struct { offset: u64, len: u64 },
    stream: struct { offset: u64, len: u64, fin: bool },
    max_data,
    max_stream_data,
};

const MAX_FRAMES = 6;

const SentPacket = struct {
    pn: u64,
    time: u64,
    size: u16,
    ack_eliciting: bool,
    in_flight: bool,
    frames: [MAX_FRAMES]Frame = undefined,
    num_frames: u8 = 0,
};

/// A packet number space with its keys.
const PnSpace = struct {
    tx: ?Keys = null,
    rx: ?Keys = null,
    discarded: bool = false,
    next_pn: u64 = 0,
    largest_acked: ?u64 = null,
    /// The packet numbers that were received, for the ACK frames.
    received: RangeSet = .{},
    largest_received: ?u64 = null,
    ack_pending: bool = false,
    sent: std.ArrayList(SentPacket) = .empty,
    time_of_last_ack_eliciting: ?u64 = null,
    loss_time: ?u64 = null,
    /// The bytes of the handshake messages of the client at this level that are sent next: the new ones from
    /// `crypto_sent`, the lost ones in `crypto_retx`.
    crypto_sent: u64 = 0,
    crypto_retx: RangeSet = .{},
    /// A probe packet is due (probe timeout).
    probe: u8 = 0,

    fn deinit(self: *PnSpace) void {
        self.received.deinit();
        self.sent.deinit(gpa);
        self.crypto_retx.deinit();
    }
};

/// The parameters of the server that the client uses.
const PeerParams = struct {
    max_data: u64 = 0,
    max_stream_data_bidi_remote: u64 = 0,
    max_streams_bidi: u64 = 0,
    max_idle_timeout_ms: u64 = 0,
    max_ack_delay_ms: u64 = 25,
    ack_delay_exponent: u6 = 3,
};

const Buffered = struct { level: Space, data: []u8 };

pub const Conn = struct {
    tls: Tls,
    dcid: [20]u8 = undefined,
    dcid_len: u8 = INITIAL_DCID_LEN,
    original_dcid: [INITIAL_DCID_LEN]u8 = undefined,
    scid: [CID_LEN]u8 = undefined,
    got_server_initial: bool = false,
    spaces: [3]PnSpace = .{ .{}, .{}, .{} },
    params_checked: bool = false,
    peer: PeerParams = .{},
    debug: bool = false,

    established: bool = false,
    confirmed: bool = false,
    closed: bool = false,
    close_reason: CloseReason = .failed,
    close_detail: CloseDetail = .none,
    /// The reason phrase of the CONNECTION_CLOSE of the server (cut to its size).
    peer_reason: [64]u8 = undefined,
    peer_reason_len: u8 = 0,
    /// A CONNECTION_CLOSE to send: the space and the frame (0x1c with the error code or 0x1d).
    close_pending: ?struct { space: Space, app: bool, code: u64 } = null,
    /// The datagrams that are ready to be sent (the CONNECTION_CLOSE).

    // Recovery (RFC 9002)
    srtt: u64 = INITIAL_RTT_NS,
    rttvar: u64 = INITIAL_RTT_NS / 2,
    min_rtt: u64 = std.math.maxInt(u64),
    has_rtt_sample: bool = false,
    pto_count: u6 = 0,
    cwnd: u64 = INITIAL_CWND,
    ssthresh: u64 = std.math.maxInt(u64),
    bytes_in_flight: u64 = 0,
    recovery_start: u64 = 0,
    last_received: u64 = 0,
    last_sent_ack_eliciting: u64 = 0,

    // The stream (client-initiated bidirectional stream 0)
    stream_open: bool = false,
    /// The data to send, from offset `tx_base`; the prefix that the server acknowledged is dropped.
    tx: std.ArrayList(u8) = .empty,
    tx_base: u64 = 0,
    /// The offset of the next new data to send.
    tx_sent: u64 = 0,
    tx_retx: RangeSet = .{},
    tx_acked: RangeSet = .{},
    fin_requested: bool = false,
    fin_sent: bool = false,
    fin_retx: bool = false,
    peer_max_stream_data: u64 = 0,
    peer_max_data: u64 = 0,
    /// The received data, in a ring from `rx_read` of RX_MIN up to STREAM_WINDOW bytes (`growRx`).
    rx: []u8 = &.{},
    rx_read: u64 = 0,
    rx_ranges: RangeSet = .{},
    rx_fin: ?u64 = null,
    local_max_stream_data: u64 = STREAM_WINDOW,
    local_max_data: u64 = CONN_WINDOW,
    send_max_data: bool = false,
    send_max_stream_data: bool = false,
    path_response: ?[8]u8 = null,

    buffered: [MAX_BUFFERED]?Buffered = @splat(null),

    /// Creates the connection and queues the ClientHello. The connection is initialized where it lives and takes over
    /// `t`: a Conn is large (11 KB on the ESP32), so it is not built on the stack and copied. On an error everything
    /// is freed, `t` too.
    pub fn init(c: *Conn, t: Tls, debug: bool) error{OutOfMemory}!void {
        c.* = .{ .tls = t, .debug = debug };
        errdefer c.deinit();
        sys.fillRandom(c.dcid[0..INITIAL_DCID_LEN]);
        c.original_dcid = c.dcid[0..INITIAL_DCID_LEN].*;
        sys.fillRandom(&c.scid);
        const secrets = crypto.initialSecrets(&c.original_dcid);
        Keys.set(&c.spaces[0].tx, secrets.client);
        Keys.set(&c.spaces[0].rx, secrets.server);
        c.last_received = sys.monotonicNs();

        var params: std.ArrayList(u8) = .empty;
        defer params.deinit(gpa);
        try putParam(&params, 0x05, STREAM_WINDOW); // initial_max_stream_data_bidi_local
        try putParam(&params, 0x04, CONN_WINDOW); // initial_max_data
        try putParam(&params, 0x01, IDLE_TIMEOUT_MS); // max_idle_timeout
        try putParam(&params, 0x03, MAX_UDP_PAYLOAD); // max_udp_payload_size
        try putVarint(&params, 0x0f); // initial_source_connection_id
        try putVarint(&params, CID_LEN);
        try params.appendSlice(gpa, &c.scid);
        c.tls.start(params.items) catch return error.OutOfMemory;
    }

    pub fn deinit(self: *Conn) void {
        self.tls.deinit();
        for (&self.spaces) |*s| s.deinit();
        self.tx.deinit(gpa);
        self.tx_retx.deinit();
        self.tx_acked.deinit();
        self.rx_ranges.deinit();
        if (self.rx.len > 0) gpa.free(self.rx);
        for (&self.buffered) |*b| if (b.*) |x| gpa.free(x.data);
    }

    fn log(self: *const Conn, comptime fmt: []const u8, args: anytype) void {
        if (self.debug) sys.eprint("scion_quic: " ++ fmt ++ "\n", args);
    }

    // ---- closing ----

    /// Closes the connection because of an error of the transport, with a CONNECTION_CLOSE to the server.
    fn fail(self: *Conn, code: u64) void {
        if (self.closed) return;
        self.log("closing with error 0x{x}", .{code});
        self.close_detail = .{ .local_error = code };
        self.close_pending = .{ .space = self.highestSpace(), .app = false, .code = code };
        self.closed = true;
        self.close_reason = .failed;
    }

    /// The server closed the connection, or it timed out: nothing is sent.
    fn drain(self: *Conn) void {
        self.closed = true;
        self.close_reason = .failed;
    }

    /// Closes the connection on behalf of the application (application error 0).
    pub fn close(self: *Conn) void {
        if (self.closed) return;
        const space = self.highestSpace();
        if (space == .application) {
            self.close_pending = .{ .space = .application, .app = true, .code = 0 };
        } else {
            // Before the handshake is done, an application close is sent as APPLICATION_ERROR of the transport
            self.close_pending = .{ .space = space, .app = false, .code = APPLICATION_ERROR };
        }
        self.closed = true;
        self.close_reason = .local;
    }

    /// Why the connection closed, as text in `buf` (at least 160 bytes for the whole text), e.g. "TLS alert
    /// bad_certificate (42): the certificate is not issued by a trusted CA". Empty while it is open.
    pub fn describeClose(self: *const Conn, buf: []u8) []const u8 {
        if (!self.closed) return "";
        var w: std.Io.Writer = .fixed(buf);
        self.writeClose(&w) catch {};
        return w.buffered();
    }

    fn writeClose(self: *const Conn, w: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (self.close_detail) {
            .none => try w.writeAll(if (self.close_reason == .local) "closed by the application" else "closed"),
            .idle_timeout => try w.writeAll("idle timeout, nothing came from the server"),
            .local_error => |code| {
                if (code >= CRYPTO_ERROR and code < CRYPTO_ERROR + 0x100) {
                    const alert = self.tls.alert;
                    try w.print("TLS alert {s} ({d})", .{ @tagName(alert), @intFromEnum(alert) });
                    if (self.tls.failure.len > 0) try w.print(": {s}", .{self.tls.failure});
                } else {
                    try w.print("QUIC error 0x{x} of the client", .{code});
                }
            },
            .peer_error => |e| {
                if (e.app) {
                    try w.print("the server closed it (application error 0x{x})", .{e.code});
                } else if (e.code >= CRYPTO_ERROR and e.code < CRYPTO_ERROR + 0x100) {
                    const alert = e.code - CRYPTO_ERROR;
                    if (std.enums.fromInt(tls_mod.Alert, alert)) |a| {
                        try w.print("the server sent TLS alert {s} ({d})", .{ @tagName(a), alert });
                    } else {
                        try w.print("the server sent TLS alert {d}", .{alert});
                    }
                } else {
                    try w.print("the server closed it (QUIC error 0x{x})", .{e.code});
                }
                if (self.peer_reason_len > 0) try w.print(": {s}", .{self.peer_reason[0..self.peer_reason_len]});
            },
        }
    }

    fn highestSpace(self: *const Conn) Space {
        if (self.spaces[2].tx != null) return .application;
        if (self.spaces[1].tx != null and !self.spaces[1].discarded) return .handshake;
        return .initial;
    }

    // ---- receiving ----

    /// Processes a received datagram (modified in place).
    pub fn receiveDatagram(self: *Conn, datagram: []u8, now: u64) void {
        var rest = datagram;
        while (rest.len > 0 and !self.closed) {
            const n = self.receivePacket(rest, now) catch |e| switch (e) {
                error.Drop => return,
                error.OutOfMemory => {
                    self.fail(INTERNAL_ERROR);
                    return;
                },
            };
            rest = rest[n..];
        }
    }

    const RecvError = error{ Drop, OutOfMemory };

    /// Processes one packet at the start of the buffer; returns its length.
    fn receivePacket(self: *Conn, buf: []u8, now: u64) RecvError!usize {
        if (buf.len < 1 + CID_LEN + PN_LEN) return error.Drop;
        const first = buf[0];
        var space: Space = .application;
        var pn_offset: usize = undefined;
        var end: usize = buf.len;
        var scid: []const u8 = &.{};
        if (first & 0x80 != 0) {
            // Long header
            if (buf.len < 7) return error.Drop;
            const version = std.mem.readInt(u32, buf[1..5], .big);
            if (version != 1) return error.Drop; // version negotiation is not supported
            var p: usize = 5;
            const dcid_len = buf[p];
            p += 1;
            if (dcid_len > 20 or buf.len < p + dcid_len + 1) return error.Drop;
            if (!std.mem.eql(u8, buf[p..][0..dcid_len], &self.scid)) return error.Drop;
            p += dcid_len;
            const scid_len = buf[p];
            p += 1;
            if (scid_len > 20 or buf.len < p + scid_len) return error.Drop;
            scid = buf[p..][0..scid_len];
            p += scid_len;
            const ty = (first >> 4) & 0x3;
            space = switch (ty) {
                0 => .initial,
                2 => .handshake,
                else => return error.Drop, // 0-RTT and Retry are not supported
            };
            if (space == .initial) {
                const token_len = readVarint(buf, &p) orelse return error.Drop;
                if (token_len > buf.len - p) return error.Drop;
                p += @intCast(token_len);
            }
            const length = readVarint(buf, &p) orelse return error.Drop;
            if (length > buf.len - p) return error.Drop;
            pn_offset = p;
            end = p + @as(usize, @intCast(length));
        } else {
            if (!std.mem.eql(u8, buf[1..][0..CID_LEN], &self.scid)) return error.Drop;
            pn_offset = 1 + CID_LEN;
        }
        const packet = buf[0..end];

        const s = &self.spaces[@intFromEnum(space)];
        if (s.discarded) return end;
        const keys = if (s.rx) |*k| k else {
            // The keys come with the handshake messages that the packet may have overtaken
            self.buffer(space, packet) catch {};
            return end;
        };

        // Header protection
        if (packet.len < pn_offset + 4 + crypto.SAMPLE_LEN) return error.Drop;
        const mask = keys.mask(packet[pn_offset + 4 ..][0..crypto.SAMPLE_LEN]);
        packet[0] ^= mask[0] & @as(u8, if (first & 0x80 != 0) 0x0f else 0x1f);
        const pn_len: usize = (packet[0] & 0x3) + 1;
        if (packet.len < pn_offset + pn_len + crypto.TAG_LEN) return error.Drop;
        var truncated: u64 = 0;
        for (0..pn_len) |i| {
            packet[pn_offset + i] ^= mask[1 + i];
            truncated = (truncated << 8) | packet[pn_offset + i];
        }
        const pn = decodePn(s.largest_received, truncated, pn_len * 8);

        const header = packet[0 .. pn_offset + pn_len];
        const payload = packet[pn_offset + pn_len .. packet.len - crypto.TAG_LEN];
        const tag = packet[packet.len - crypto.TAG_LEN ..][0..crypto.TAG_LEN].*;
        keys.open(pn, header, payload, tag) catch return error.Drop;
        if (s.received.contains(pn)) return end; // a duplicate

        if (space == .initial and !self.got_server_initial) {
            // The server chose its connection ID: it is the destination from now on
            self.got_server_initial = true;
            @memcpy(self.dcid[0..scid.len], scid);
            self.dcid_len = @intCast(scid.len);
        }
        self.last_received = now;

        const ack_eliciting = try self.processFrames(space, payload, now);
        try s.received.add(pn, pn + 1);
        s.received.keepLast(MAX_ACK_RANGES);
        if (s.largest_received == null or pn > s.largest_received.?) s.largest_received = pn;
        if (ack_eliciting) s.ack_pending = true;

        try self.afterHandshakeProgress();
        return end;
    }

    fn buffer(self: *Conn, space: Space, packet: []const u8) error{OutOfMemory}!void {
        for (&self.buffered) |*b| {
            if (b.* == null) {
                b.* = .{ .level = space, .data = try gpa.dupe(u8, packet) };
                return;
            }
        }
    }

    fn processBuffered(self: *Conn, now: u64) void {
        for (&self.buffered) |*b| {
            const x = b.* orelse continue;
            if (self.spaces[@intFromEnum(x.level)].rx == null) continue;
            b.* = null;
            defer gpa.free(x.data);
            _ = self.receivePacket(x.data, now) catch {};
        }
    }

    /// Installs the keys that the handshake produced, opens the stream and discards the keys that are not needed.
    fn afterHandshakeProgress(self: *Conn) RecvError!void {
        if (self.closed) return;
        if (self.tls.has_handshake_keys and self.spaces[1].tx == null) {
            Keys.set(&self.spaces[1].tx, self.tls.client_handshake);
            Keys.set(&self.spaces[1].rx, self.tls.server_handshake);
            self.log("handshake keys installed", .{});
            self.processBuffered(self.last_received);
        }
        if (self.tls.peer_transport_params.len > 0 and !self.params_checked) {
            self.params_checked = true;
            self.readPeerParams() catch {
                self.fail(TRANSPORT_PARAMETER_ERROR);
                return;
            };
        }
        if (self.tls.has_application_keys and self.spaces[2].tx == null) {
            Keys.set(&self.spaces[2].tx, self.tls.client_application);
            Keys.set(&self.spaces[2].rx, self.tls.server_application);
            if (self.peer.max_streams_bidi < 1) {
                self.fail(STREAM_STATE_ERROR);
                return;
            }
            self.established = true;
            self.stream_open = true;
            self.log("handshake completed", .{});
            self.processBuffered(self.last_received);
        }
    }

    fn readPeerParams(self: *Conn) error{Invalid}!void {
        const buf = self.tls.peer_transport_params;
        var p: usize = 0;
        var has_original = false;
        var has_initial_scid = false;
        while (p < buf.len) {
            const id = readVarint(buf, &p) orelse return error.Invalid;
            const len = readVarint(buf, &p) orelse return error.Invalid;
            if (len > buf.len - p) return error.Invalid;
            const value = buf[p..][0..@intCast(len)];
            p += @intCast(len);
            var vp: usize = 0;
            switch (id) {
                0x00 => {
                    if (!std.mem.eql(u8, value, &self.original_dcid)) return error.Invalid;
                    has_original = true;
                },
                0x0f => {
                    if (!std.mem.eql(u8, value, self.dcid[0..self.dcid_len])) return error.Invalid;
                    has_initial_scid = true;
                },
                0x10 => return error.Invalid, // retry_source_connection_id: there was no Retry
                0x01 => self.peer.max_idle_timeout_ms = readVarint(value, &vp) orelse return error.Invalid,
                0x04 => self.peer.max_data = readVarint(value, &vp) orelse return error.Invalid,
                0x06 => self.peer.max_stream_data_bidi_remote = readVarint(value, &vp) orelse return error.Invalid,
                0x08 => self.peer.max_streams_bidi = readVarint(value, &vp) orelse return error.Invalid,
                0x0a => {
                    const e = readVarint(value, &vp) orelse return error.Invalid;
                    if (e > 20) return error.Invalid;
                    self.peer.ack_delay_exponent = @intCast(e);
                },
                0x0b => self.peer.max_ack_delay_ms = readVarint(value, &vp) orelse return error.Invalid,
                else => {},
            }
        }
        if (!has_original or !has_initial_scid) return error.Invalid;
        self.peer_max_data = self.peer.max_data;
        self.peer_max_stream_data = self.peer.max_stream_data_bidi_remote;
    }

    /// Processes the frames of a packet; returns whether the packet is ack-eliciting.
    fn processFrames(self: *Conn, space: Space, payload: []const u8, now: u64) RecvError!bool {
        var p: usize = 0;
        var ack_eliciting = false;
        while (p < payload.len and !self.closed) {
            const ty = readVarint(payload, &p) orelse return self.frameError();
            if (ty != 0x00 and ty != 0x02 and ty != 0x03 and ty != 0x1c and ty != 0x1d) ack_eliciting = true;
            // Only PADDING, PING, ACK, CRYPTO and CONNECTION_CLOSE are allowed in Initial and Handshake packets
            if (space != .application and !(ty <= 0x03 or ty == 0x06 or ty == 0x1c)) {
                self.fail(PROTOCOL_VIOLATION);
                return error.Drop;
            }
            switch (ty) {
                0x00, 0x01 => {}, // PADDING, PING
                0x02, 0x03 => try self.processAck(space, payload, &p, ty == 0x03, now),
                0x04 => { // RESET_STREAM
                    _ = readVarint(payload, &p) orelse return self.frameError();
                    _ = readVarint(payload, &p) orelse return self.frameError();
                    const final_size = readVarint(payload, &p) orelse return self.frameError();
                    if (self.rx_fin == null) self.rx_fin = @max(final_size, self.rx_read);
                },
                0x05 => { // STOP_SENDING
                    _ = readVarint(payload, &p) orelse return self.frameError();
                    _ = readVarint(payload, &p) orelse return self.frameError();
                },
                0x06 => { // CRYPTO
                    const offset = readVarint(payload, &p) orelse return self.frameError();
                    const len = readVarint(payload, &p) orelse return self.frameError();
                    if (len > payload.len - p) return self.frameError();
                    const data = payload[p..][0..@intCast(len)];
                    p += @intCast(len);
                    self.tls.receive(space.level(), offset, data) catch |e| switch (e) {
                        error.OutOfMemory => return error.OutOfMemory,
                        error.TlsAlert => {
                            self.log("TLS alert {d}", .{@intFromEnum(self.tls.alert)});
                            self.fail(CRYPTO_ERROR + @as(u64, @intFromEnum(self.tls.alert)));
                            return error.Drop;
                        },
                    };
                },
                0x07 => { // NEW_TOKEN
                    const len = readVarint(payload, &p) orelse return self.frameError();
                    if (len > payload.len - p) return self.frameError();
                    p += @intCast(len);
                },
                0x08...0x0f => try self.processStream(payload, &p, @intCast(ty)),
                0x10 => { // MAX_DATA
                    const max = readVarint(payload, &p) orelse return self.frameError();
                    self.peer_max_data = @max(self.peer_max_data, max);
                },
                0x11 => { // MAX_STREAM_DATA
                    const id = readVarint(payload, &p) orelse return self.frameError();
                    const max = readVarint(payload, &p) orelse return self.frameError();
                    if (id == 0) self.peer_max_stream_data = @max(self.peer_max_stream_data, max);
                },
                0x12, 0x13, 0x14, 0x16, 0x17, 0x19 => _ = readVarint(payload, &p) orelse return self.frameError(),
                0x15 => {
                    _ = readVarint(payload, &p) orelse return self.frameError();
                    _ = readVarint(payload, &p) orelse return self.frameError();
                },
                0x18 => { // NEW_CONNECTION_ID: the client keeps its connection ID
                    _ = readVarint(payload, &p) orelse return self.frameError();
                    _ = readVarint(payload, &p) orelse return self.frameError();
                    if (p >= payload.len) return self.frameError();
                    const len = payload[p];
                    p += 1;
                    if (len < 1 or len > 20 or payload.len - p < @as(usize, len) + 16) return self.frameError();
                    p += @as(usize, len) + 16;
                },
                0x1a => { // PATH_CHALLENGE
                    if (payload.len - p < 8) return self.frameError();
                    self.path_response = payload[p..][0..8].*;
                    p += 8;
                },
                0x1b => {
                    if (payload.len - p < 8) return self.frameError();
                    p += 8;
                },
                0x1c, 0x1d => { // CONNECTION_CLOSE
                    const code = readVarint(payload, &p) orelse return self.frameError();
                    if (ty == 0x1c) _ = readVarint(payload, &p) orelse return self.frameError();
                    const len = readVarint(payload, &p) orelse return self.frameError();
                    if (len > payload.len - p) return self.frameError();
                    const phrase = payload[p..][0..@intCast(len)];
                    p += @intCast(len);
                    self.log("the server closed the connection (error 0x{x})", .{code});
                    self.close_detail = .{ .peer_error = .{ .code = code, .app = ty == 0x1d } };
                    self.peer_reason_len = @intCast(@min(phrase.len, self.peer_reason.len));
                    @memcpy(self.peer_reason[0..self.peer_reason_len], phrase[0..self.peer_reason_len]);
                    self.drain();
                },
                0x1e => { // HANDSHAKE_DONE
                    if (!self.confirmed) {
                        self.confirmed = true;
                        self.discardSpace(.handshake);
                    }
                },
                else => return self.frameError(),
            }
        }
        return ack_eliciting;
    }

    fn frameError(self: *Conn) RecvError {
        self.fail(FRAME_ENCODING_ERROR);
        return error.Drop;
    }

    fn processStream(self: *Conn, payload: []const u8, p: *usize, ty: u8) RecvError!void {
        const id = readVarint(payload, p) orelse return self.frameError();
        const offset = if (ty & 0x04 != 0) readVarint(payload, p) orelse return self.frameError() else 0;
        const len = if (ty & 0x02 != 0) readVarint(payload, p) orelse return self.frameError() else payload.len - p.*;
        if (len > payload.len - p.*) return self.frameError();
        const data = payload[p.*..][0..@intCast(len)];
        p.* += @intCast(len);
        // The server cannot open streams (the client allows none)
        if (id != 0 or !self.stream_open) {
            self.fail(STREAM_STATE_ERROR);
            return error.Drop;
        }
        const end = offset + len;
        if (end > self.local_max_stream_data or end > self.local_max_data) {
            self.fail(FLOW_CONTROL_ERROR);
            return error.Drop;
        }
        if (ty & 0x01 != 0) self.rx_fin = end;
        if (end <= self.rx_read or len == 0) return;
        try self.growRx(end);
        // Store the new bytes in the ring
        var o = @max(offset, self.rx_read);
        while (o < end) : (o += 1) self.rx[@intCast(o % self.rx.len)] = data[@intCast(o - offset)];
        try self.rx_ranges.add(@max(offset, self.rx_read), end);
    }

    /// Makes the receive ring large enough for the data up to `end`: it starts at RX_MIN bytes and doubles up to
    /// STREAM_WINDOW (which flow control keeps `end - rx_read` within), so that a connection that receives little
    /// (an MQTT publisher gets a few bytes of acknowledgements) does not hold the whole window.
    fn growRx(self: *Conn, end: u64) error{OutOfMemory}!void {
        const need: usize = @intCast(end - self.rx_read);
        if (need <= self.rx.len) return;
        var size: usize = @max(self.rx.len, RX_MIN);
        while (size < need) size *= 2;
        const new = try gpa.alloc(u8, @min(size, STREAM_WINDOW));
        if (self.rx.len > 0) {
            // The bytes of the old ring keep their offsets: those from rx_read on are the ones that can be in use
            var o = self.rx_read;
            while (o < self.rx_read + self.rx.len) : (o += 1) new[@intCast(o % new.len)] = self.rx[@intCast(o % self.rx.len)];
            gpa.free(self.rx);
        }
        self.rx = new;
    }

    /// The end of the received data that the application can read (contiguous from `rx_read`).
    fn rxReadable(self: *const Conn) u64 {
        const r = self.rx_ranges.first() orelse return self.rx_read;
        return if (r.start <= self.rx_read) r.end else self.rx_read;
    }

    fn processAck(self: *Conn, space: Space, payload: []const u8, p: *usize, ecn: bool, now: u64) RecvError!void {
        const largest = readVarint(payload, p) orelse return self.frameError();
        const delay = readVarint(payload, p) orelse return self.frameError();
        const range_count = readVarint(payload, p) orelse return self.frameError();
        const first_range = readVarint(payload, p) orelse return self.frameError();
        if (first_range > largest) return self.frameError();

        var acked: RangeSet = .{};
        defer acked.deinit();
        var hi = largest;
        var lo = largest - first_range;
        try acked.add(lo, hi + 1);
        var i: u64 = 0;
        while (i < range_count) : (i += 1) {
            const gap = readVarint(payload, p) orelse return self.frameError();
            const len = readVarint(payload, p) orelse return self.frameError();
            if (gap + 2 > lo) return self.frameError();
            hi = lo - gap - 2;
            if (len > hi) return self.frameError();
            lo = hi - len;
            try acked.add(lo, hi + 1);
        }
        if (ecn) for (0..3) |_| {
            _ = readVarint(payload, p) orelse return self.frameError();
        };

        const s = &self.spaces[@intFromEnum(space)];
        if (largest >= s.next_pn) {
            self.fail(PROTOCOL_VIOLATION);
            return error.Drop;
        }
        if (s.largest_acked == null or largest > s.largest_acked.?) s.largest_acked = largest;

        // The packets that are newly acknowledged
        var newly_largest: ?SentPacket = null;
        var any_ack_eliciting = false;
        var k: usize = 0;
        while (k < s.sent.items.len) {
            const pkt = s.sent.items[k];
            if (!acked.contains(pkt.pn)) {
                k += 1;
                continue;
            }
            if (newly_largest == null or pkt.pn > newly_largest.?.pn) newly_largest = pkt;
            any_ack_eliciting = any_ack_eliciting or pkt.ack_eliciting;
            try self.onAcked(space, &pkt);
            _ = s.sent.orderedRemove(k);
        }
        const newest = newly_largest orelse return;

        // An RTT sample (RFC 9002, section 5)
        if (newest.pn == largest and any_ack_eliciting) {
            var ack_delay = delay << self.peer.ack_delay_exponent;
            ack_delay *= std.time.ns_per_us;
            if (self.confirmed) ack_delay = @min(ack_delay, self.peer.max_ack_delay_ms * NS_PER_MS);
            self.updateRtt(now -| newest.time, if (space == .application) ack_delay else 0);
        }
        self.pto_count = 0;
        try self.detectLoss(space, now);
    }

    fn updateRtt(self: *Conn, latest: u64, ack_delay: u64) void {
        if (!self.has_rtt_sample) {
            self.has_rtt_sample = true;
            self.min_rtt = latest;
            self.srtt = latest;
            self.rttvar = latest / 2;
            return;
        }
        self.min_rtt = @min(self.min_rtt, latest);
        const adjusted = if (latest >= self.min_rtt + ack_delay) latest - ack_delay else latest;
        const diff = if (self.srtt > adjusted) self.srtt - adjusted else adjusted - self.srtt;
        self.rttvar = (3 * self.rttvar + diff) / 4;
        self.srtt = (7 * self.srtt + adjusted) / 8;
    }

    fn onAcked(self: *Conn, space: Space, pkt: *const SentPacket) error{OutOfMemory}!void {
        if (pkt.in_flight) {
            self.bytes_in_flight -|= pkt.size;
            // NewReno: no growth in the recovery period
            if (pkt.time > self.recovery_start) {
                if (self.cwnd < self.ssthresh) {
                    self.cwnd += pkt.size;
                } else {
                    self.cwnd += MAX_UDP_PAYLOAD * @as(u64, pkt.size) / self.cwnd;
                }
            }
        }
        const s = &self.spaces[@intFromEnum(space)];
        for (pkt.frames[0..pkt.num_frames]) |f| switch (f) {
            .crypto => |c| try s.crypto_retx.remove(c.offset, c.offset + c.len),
            .stream => |st| {
                try self.tx_retx.remove(st.offset, st.offset + st.len);
                try self.tx_acked.add(st.offset, st.offset + st.len);
                if (st.fin) self.fin_retx = false;
            },
            else => {},
        };
        // Drop the acknowledged prefix of the data to send
        if (self.tx_acked.first()) |r| {
            if (r.start <= self.tx_base and r.end > self.tx_base) {
                const n: usize = @intCast(r.end - self.tx_base);
                @memmove(self.tx.items[0 .. self.tx.items.len - n], self.tx.items[n..]);
                self.tx.shrinkRetainingCapacity(self.tx.items.len - n);
                self.tx_base = r.end;
            }
        }
    }

    fn lossDelay(self: *const Conn) u64 {
        const rtt = @max(self.srtt, if (self.has_rtt_sample) self.min_rtt else self.srtt);
        return @max(rtt * 9 / 8, GRANULARITY_NS);
    }

    // Declares the packets lost that are 3 packet numbers or the loss delay older than the largest acknowledged one
    fn detectLoss(self: *Conn, space: Space, now: u64) error{OutOfMemory}!void {
        const s = &self.spaces[@intFromEnum(space)];
        const largest = s.largest_acked orelse return;
        s.loss_time = null;
        const delay = self.lossDelay();
        var k: usize = 0;
        var lost_latest: u64 = 0;
        var any_lost = false;
        while (k < s.sent.items.len) {
            const pkt = s.sent.items[k];
            if (pkt.pn > largest) {
                k += 1;
                continue;
            }
            if (largest - pkt.pn >= 3 or pkt.time + delay <= now) {
                try self.onLost(space, &pkt);
                if (pkt.in_flight) {
                    any_lost = true;
                    lost_latest = @max(lost_latest, pkt.time);
                }
                _ = s.sent.orderedRemove(k);
            } else {
                const t = pkt.time + delay;
                s.loss_time = if (s.loss_time) |lt| @min(lt, t) else t;
                k += 1;
            }
        }
        // NewReno: a congestion event
        if (any_lost and lost_latest > self.recovery_start) {
            self.recovery_start = now;
            self.ssthresh = @max(self.cwnd / 2, MIN_CWND);
            self.cwnd = self.ssthresh;
        }
    }

    // Queues the frames of a lost packet to be sent again
    fn onLost(self: *Conn, space: Space, pkt: *const SentPacket) error{OutOfMemory}!void {
        if (pkt.in_flight) self.bytes_in_flight -|= pkt.size;
        const s = &self.spaces[@intFromEnum(space)];
        for (pkt.frames[0..pkt.num_frames]) |f| switch (f) {
            .crypto => |c| try s.crypto_retx.add(c.offset, c.offset + c.len),
            .stream => |st| {
                // Only what was not acknowledged in the meantime
                const end = st.offset + st.len;
                if (end > self.tx_base) try self.tx_retx.add(@max(st.offset, self.tx_base), end);
                for (self.tx_acked.items.items) |r| try self.tx_retx.remove(r.start, r.end);
                if (st.fin) self.fin_retx = true;
            },
            .max_data => self.send_max_data = true,
            .max_stream_data => self.send_max_stream_data = true,
        };
    }

    fn discardSpace(self: *Conn, space: Space) void {
        const s = &self.spaces[@intFromEnum(space)];
        if (s.discarded) return;
        for (s.sent.items) |pkt| {
            if (pkt.in_flight) self.bytes_in_flight -|= pkt.size;
        }
        s.sent.clearRetainingCapacity();
        s.crypto_retx.clear();
        s.tx = null;
        s.rx = null;
        s.discarded = true;
        s.loss_time = null;
        s.ack_pending = false;
        s.probe = 0;
        self.pto_count = 0;
    }

    // ---- timers ----

    fn ptoBase(self: *const Conn) u64 {
        return self.srtt + @max(4 * self.rttvar, GRANULARITY_NS);
    }

    fn idleTimeout(self: *const Conn) u64 {
        var idle: u64 = IDLE_TIMEOUT_MS * NS_PER_MS;
        if (self.peer.max_idle_timeout_ms > 0) idle = @min(idle, self.peer.max_idle_timeout_ms * NS_PER_MS);
        return @max(idle, 3 * self.ptoBase());
    }

    const Timer = struct { time: u64, space: Space, kind: enum { loss, pto } };

    // The time of the loss detection timer: the earliest loss time, else the probe timeout
    fn lossTimer(self: *const Conn) ?Timer {
        var best: ?Timer = null;
        for (&self.spaces, 0..) |*s, i| {
            if (s.discarded) continue;
            if (s.loss_time) |t| {
                if (best == null or t < best.?.time) best = .{ .time = t, .space = @enumFromInt(i), .kind = .loss };
            }
        }
        if (best) |b| return b;

        const backoff = @as(u64, 1) << self.pto_count;
        for (&self.spaces, 0..) |*s, i| {
            if (s.discarded) continue;
            const space: Space = @enumFromInt(i);
            // The application data is only probed once the handshake is done
            if (space == .application and !self.established) continue;
            const last = s.time_of_last_ack_eliciting orelse continue;
            if (!hasAckElicitingInFlight(s)) continue;
            var duration = self.ptoBase() * backoff;
            if (space == .application) duration += self.peer.max_ack_delay_ms * NS_PER_MS * backoff;
            const t = last + duration;
            if (best == null or t < best.?.time) best = .{ .time = t, .space = space, .kind = .pto };
        }
        if (best == null and !self.confirmed) {
            // The client probes until the handshake is confirmed, so that the server is not blocked by its
            // amplification limit (RFC 9002, section 6.2.2.1)
            const space: Space = if (self.spaces[1].tx != null) .handshake else .initial;
            const last = if (self.last_sent_ack_eliciting > 0) self.last_sent_ack_eliciting else self.last_received;
            best = .{ .time = last + self.ptoBase() * backoff, .space = space, .kind = .pto };
        }
        return best;
    }

    /// The time in nanoseconds (monotonic) at which `onTimeout` is due, null if none.
    pub fn expiry(self: *const Conn) ?u64 {
        if (self.closed) return null;
        const idle = self.last_received + self.idleTimeout();
        const t = self.lossTimer() orelse return idle;
        return @min(t.time, idle);
    }

    /// Handles the timers that expired.
    pub fn onTimeout(self: *Conn, now: u64) void {
        if (self.closed) return;
        if (now >= self.last_received + self.idleTimeout()) {
            self.log("idle timeout", .{});
            self.close_detail = .idle_timeout;
            self.drain();
            return;
        }
        const t = self.lossTimer() orelse return;
        if (t.time > now) return;
        switch (t.kind) {
            .loss => self.detectLoss(t.space, now) catch self.fail(INTERNAL_ERROR),
            .pto => {
                self.pto_count +|= 1;
                if (self.pto_count > 20) self.pto_count = 20;
                // Probe: everything in flight of the space is sent again (or a PING)
                const s = &self.spaces[@intFromEnum(t.space)];
                for (s.sent.items) |pkt| {
                    if (pkt.ack_eliciting) self.onLost(t.space, &pkt) catch {};
                }
                s.sent.clearRetainingCapacity();
                s.probe = 1;
                self.log("probe timeout in space {d}", .{@intFromEnum(t.space)});
            },
        }
    }

    // ---- sending ----

    fn canSendStream(self: *const Conn) bool {
        if (!self.stream_open or self.spaces[2].tx == null) return false;
        if (!self.tx_retx.isEmpty() or self.fin_retx) return true;
        const limit = @min(self.peer_max_stream_data, self.peer_max_data);
        const end = self.tx_base + self.tx.items.len;
        if (self.tx_sent < end and self.tx_sent < limit) return true;
        return self.fin_requested and !self.fin_sent and self.tx_sent == end;
    }

    /// Writes the next packet to send into `out` (one packet per datagram); returns its length, 0 if there is nothing
    /// to send.
    pub fn nextDatagram(self: *Conn, out: *[MAX_UDP_PAYLOAD]u8, now: u64) usize {
        if (self.close_pending) |cp| {
            self.close_pending = null;
            return self.buildClose(cp.space, cp.app, cp.code, out);
        }
        if (self.closed) return 0;
        for ([_]Space{ .initial, .handshake, .application }) |space| {
            const n = self.buildPacket(space, out, now) catch {
                self.fail(INTERNAL_ERROR);
                return 0;
            };
            if (n > 0) {
                // The client discards the Initial keys when it first sends a Handshake packet
                if (space == .handshake and !self.spaces[0].discarded) self.discardSpace(.initial);
                return n;
            }
        }
        return 0;
    }

    fn headerLen(self: *const Conn, space: Space) usize {
        return switch (space) {
            .initial => 1 + 4 + 1 + self.dcid_len + 1 + CID_LEN + 1 + 2 + PN_LEN,
            .handshake => 1 + 4 + 1 + self.dcid_len + 1 + CID_LEN + 2 + PN_LEN,
            .application => 1 + self.dcid_len + PN_LEN,
        };
    }

    fn buildPacket(self: *Conn, space: Space, out: *[MAX_UDP_PAYLOAD]u8, now: u64) error{OutOfMemory}!usize {
        const s = &self.spaces[@intFromEnum(space)];
        if (s.discarded) return 0;
        const keys = if (s.tx) |*k| k else return 0;
        const hdr_len = self.headerLen(space);
        const capacity = MAX_UDP_PAYLOAD - hdr_len - crypto.TAG_LEN;
        var payload_buf: [MAX_UDP_PAYLOAD]u8 = undefined;
        var w: Writer = .{ .buf = payload_buf[0..capacity] };
        var pkt: SentPacket = .{ .pn = s.next_pn, .time = now, .size = 0, .ack_eliciting = false, .in_flight = false };
        const congestion_ok = self.bytes_in_flight + MAX_UDP_PAYLOAD <= self.cwnd or s.probe > 0;

        // ACK
        if (s.ack_pending or (!s.received.isEmpty() and space != .application and s.probe > 0)) {
            self.writeAck(s, &w);
            s.ack_pending = false;
        }

        // CRYPTO: the lost bytes first, then the new ones
        const crypto_out = self.tls.crypto_out[@intFromEnum(space)].items;
        if (congestion_ok) {
            while (s.crypto_retx.first()) |r| {
                const n = self.writeCrypto(&w, crypto_out, r.start, r.end) orelse break;
                try s.crypto_retx.remove(r.start, r.start + n);
                addFrame(&pkt, .{ .crypto = .{ .offset = r.start, .len = n } });
                if (pkt.num_frames == MAX_FRAMES) break;
            }
            if (s.crypto_sent < crypto_out.len and pkt.num_frames < MAX_FRAMES) {
                if (self.writeCrypto(&w, crypto_out, s.crypto_sent, crypto_out.len)) |n| {
                    addFrame(&pkt, .{ .crypto = .{ .offset = s.crypto_sent, .len = n } });
                    s.crypto_sent += n;
                }
            }
        }

        if (space == .application) {
            if (self.path_response) |data| {
                if (w.room() >= 9) {
                    w.byte(0x1b);
                    w.bytes(&data);
                    self.path_response = null;
                    pkt.ack_eliciting = true;
                }
            }
            if (self.send_max_data and w.room() >= 9 and pkt.num_frames < MAX_FRAMES) {
                w.varint(0x10);
                w.varint(self.local_max_data);
                self.send_max_data = false;
                addFrame(&pkt, .max_data);
            }
            if (self.send_max_stream_data and w.room() >= 10 and pkt.num_frames < MAX_FRAMES) {
                w.varint(0x11);
                w.varint(0);
                w.varint(self.local_max_stream_data);
                self.send_max_stream_data = false;
                addFrame(&pkt, .max_stream_data);
            }
            if (congestion_ok) try self.writeStreamFrames(&w, &pkt);
        }

        if (s.probe > 0 and pkt.num_frames == 0 and !pkt.ack_eliciting) {
            w.byte(0x01); // PING
            pkt.ack_eliciting = true;
        }
        if (s.probe > 0) s.probe -= 1;

        if (w.pos == 0) return 0;
        if (pkt.num_frames > 0) pkt.ack_eliciting = true;

        // The Initial datagrams of the client are padded to the full size, a short payload to the size of the sample
        const min_payload: usize = if (space == .initial) capacity else 4;
        while (w.pos < min_payload) w.byte(0x00);

        const len = self.seal(space, keys, s.next_pn, payload_buf[0..w.pos], out);
        s.next_pn += 1;
        pkt.size = @intCast(len);
        if (pkt.ack_eliciting) {
            pkt.in_flight = true;
            self.bytes_in_flight += len;
            s.time_of_last_ack_eliciting = now;
            self.last_sent_ack_eliciting = now;
            try s.sent.append(gpa, pkt);
        }
        return len;
    }

    fn writeAck(self: *const Conn, s: *const PnSpace, w: *Writer) void {
        const ranges = s.received.items.items;
        if (ranges.len == 0) return;
        var i = ranges.len - 1;
        const largest = ranges[i].end - 1;
        w.varint(0x02);
        w.varint(largest);
        // The delay is not measured: the ACK is sent right away
        w.varint(0);
        w.varint(ranges.len - 1);
        w.varint(ranges[i].end - 1 - ranges[i].start);
        while (i > 0) {
            i -= 1;
            const gap = ranges[i + 1].start - ranges[i].end - 1;
            w.varint(gap);
            w.varint(ranges[i].end - 1 - ranges[i].start);
        }
        _ = self;
    }

    // Writes a CRYPTO frame with as many of the bytes from `start` to `end` as fit; returns their number
    fn writeCrypto(self: *const Conn, w: *Writer, data: []const u8, start: u64, end: u64) ?u64 {
        _ = self;
        const overhead = 1 + 8 + 4;
        if (w.room() <= overhead) return null;
        const n = @min(end - start, w.room() - overhead);
        w.varint(0x06);
        w.varint(start);
        w.varint(n);
        w.bytes(data[@intCast(start)..][0..@intCast(n)]);
        return n;
    }

    fn writeStreamFrames(self: *Conn, w: *Writer, pkt: *SentPacket) error{OutOfMemory}!void {
        if (!self.stream_open) return;
        const overhead = 1 + 1 + 8 + 4;
        // Lost data first
        while (self.tx_retx.first()) |r| {
            if (w.room() <= overhead or pkt.num_frames == MAX_FRAMES) return;
            const n = @min(r.end - r.start, w.room() - overhead);
            const end_all = self.tx_base + self.tx.items.len;
            const fin = self.fin_sent and r.start + n == end_all and self.fin_retx;
            self.writeStream(w, r.start, n, fin);
            try self.tx_retx.remove(r.start, r.start + n);
            if (fin) self.fin_retx = false;
            addFrame(pkt, .{ .stream = .{ .offset = r.start, .len = n, .fin = fin } });
        }
        if (self.fin_retx and pkt.num_frames < MAX_FRAMES and w.room() > overhead) {
            const end_all = self.tx_base + self.tx.items.len;
            self.writeStream(w, end_all, 0, true);
            self.fin_retx = false;
            addFrame(pkt, .{ .stream = .{ .offset = end_all, .len = 0, .fin = true } });
        }
        // New data, as far as flow control allows
        if (pkt.num_frames == MAX_FRAMES or w.room() <= overhead) return;
        const end_all = self.tx_base + self.tx.items.len;
        const limit = @min(@min(self.peer_max_stream_data, self.peer_max_data), end_all);
        if (self.tx_sent < limit or (self.fin_requested and !self.fin_sent and self.tx_sent == end_all)) {
            const n = if (self.tx_sent < limit) @min(limit - self.tx_sent, w.room() - overhead) else 0;
            const fin = self.fin_requested and self.tx_sent + n == end_all;
            self.writeStream(w, self.tx_sent, n, fin);
            addFrame(pkt, .{ .stream = .{ .offset = self.tx_sent, .len = n, .fin = fin } });
            self.tx_sent += n;
            if (fin) self.fin_sent = true;
        }
    }

    fn writeStream(self: *const Conn, w: *Writer, offset: u64, len: u64, fin: bool) void {
        var ty: u8 = 0x08 | 0x02;
        if (offset > 0) ty |= 0x04;
        if (fin) ty |= 0x01;
        w.byte(ty);
        w.varint(0);
        if (offset > 0) w.varint(offset);
        w.varint(len);
        const start: usize = @intCast(offset - self.tx_base);
        w.bytes(self.tx.items[start..][0..@intCast(len)]);
    }

    fn buildClose(self: *Conn, space: Space, app: bool, code: u64, out: *[MAX_UDP_PAYLOAD]u8) usize {
        const s = &self.spaces[@intFromEnum(space)];
        const keys = if (s.tx) |*k| k else return 0;
        var payload_buf: [64]u8 = undefined;
        var w: Writer = .{ .buf = &payload_buf };
        if (app) {
            w.varint(0x1d);
            w.varint(code);
            w.varint(0);
        } else {
            w.varint(0x1c);
            w.varint(code);
            w.varint(0); // frame type
            w.varint(0);
        }
        if (space == .initial) {
            // Padded like every Initial of the client
            const capacity = MAX_UDP_PAYLOAD - self.headerLen(space) - crypto.TAG_LEN;
            var big: [MAX_UDP_PAYLOAD]u8 = @splat(0);
            @memcpy(big[0..w.pos], payload_buf[0..w.pos]);
            const len = self.seal(space, keys, s.next_pn, big[0..capacity], out);
            s.next_pn += 1;
            return len;
        }
        while (w.pos < 4) w.byte(0);
        const len = self.seal(space, keys, s.next_pn, payload_buf[0..w.pos], out);
        s.next_pn += 1;
        return len;
    }

    /// Writes the header, the encrypted payload and the tag, and applies header protection; returns the length.
    fn seal(self: *const Conn, space: Space, keys: *const Keys, pn: u64, payload: []const u8, out: *[MAX_UDP_PAYLOAD]u8) usize {
        var p: usize = 0;
        if (space == .application) {
            out[0] = 0x40 | (PN_LEN - 1);
            p = 1;
            @memcpy(out[p..][0..self.dcid_len], self.dcid[0..self.dcid_len]);
            p += self.dcid_len;
        } else {
            const ty: u8 = if (space == .initial) 0 else 2;
            out[0] = 0xc0 | (ty << 4) | (PN_LEN - 1);
            std.mem.writeInt(u32, out[1..5], 1, .big);
            out[5] = self.dcid_len;
            p = 6;
            @memcpy(out[p..][0..self.dcid_len], self.dcid[0..self.dcid_len]);
            p += self.dcid_len;
            out[p] = CID_LEN;
            p += 1;
            @memcpy(out[p..][0..CID_LEN], &self.scid);
            p += CID_LEN;
            if (space == .initial) {
                out[p] = 0; // no token
                p += 1;
            }
            const length = PN_LEN + payload.len + crypto.TAG_LEN;
            std.mem.writeInt(u16, out[p..][0..2], @intCast(0x4000 | length), .big);
            p += 2;
        }
        const pn_offset = p;
        std.mem.writeInt(u32, out[p..][0..4], @truncate(pn), .big);
        p += PN_LEN;
        const header = out[0..p];
        @memcpy(out[p..][0..payload.len], payload);
        var tag: [crypto.TAG_LEN]u8 = undefined;
        keys.seal(pn, header, out[p..][0..payload.len], &tag);
        @memcpy(out[p + payload.len ..][0..crypto.TAG_LEN], &tag);
        const len = p + payload.len + crypto.TAG_LEN;

        const mask = keys.mask(out[pn_offset + 4 ..][0..crypto.SAMPLE_LEN]);
        out[0] ^= mask[0] & @as(u8, if (space == .application) 0x1f else 0x0f);
        for (0..PN_LEN) |i| out[pn_offset + i] ^= mask[1 + i];
        return len;
    }

    // ---- the stream for the application ----

    /// Queues data on the stream.
    pub fn write(self: *Conn, data: []const u8) error{OutOfMemory}!void {
        try self.tx.appendSlice(gpa, data);
    }

    /// Reads received data; returns the number of bytes, null if none is available (and the stream is not finished).
    pub fn read(self: *Conn, buf: []u8) ?usize {
        const readable = self.rxReadable();
        if (readable == self.rx_read) {
            if (self.rx_fin) |f| if (f == self.rx_read) return 0;
            return null;
        }
        const n: usize = @intCast(@min(buf.len, readable - self.rx_read));
        for (buf[0..n], 0..) |*b, i| b.* = self.rx[@intCast((self.rx_read + i) % self.rx.len)];
        self.rx_read += n;
        self.rx_ranges.remove(0, self.rx_read) catch {};
        // Let the server send more, once half of a window was read
        if (self.rx_read + STREAM_WINDOW - self.local_max_stream_data >= STREAM_WINDOW / 2) {
            self.local_max_stream_data = self.rx_read + STREAM_WINDOW;
            self.send_max_stream_data = true;
        }
        if (self.rx_read + CONN_WINDOW - self.local_max_data >= CONN_WINDOW / 2) {
            self.local_max_data = self.rx_read + CONN_WINDOW;
            self.send_max_data = true;
        }
        return n;
    }

    /// Whether the server finished the stream and all its data was read.
    pub fn peerFinished(self: *const Conn) bool {
        return if (self.rx_fin) |f| f == self.rx_read else false;
    }
};

fn hasAckElicitingInFlight(s: *const PnSpace) bool {
    for (s.sent.items) |p| if (p.ack_eliciting) return true;
    return false;
}

fn addFrame(pkt: *SentPacket, f: Frame) void {
    pkt.frames[pkt.num_frames] = f;
    pkt.num_frames += 1;
}

/// Writes frames into a buffer that is large enough (the callers check `room`).
const Writer = struct {
    buf: []u8,
    pos: usize = 0,

    fn room(self: *const Writer) usize {
        return self.buf.len - self.pos;
    }

    fn byte(self: *Writer, b: u8) void {
        self.buf[self.pos] = b;
        self.pos += 1;
    }

    fn bytes(self: *Writer, b: []const u8) void {
        @memcpy(self.buf[self.pos..][0..b.len], b);
        self.pos += b.len;
    }

    fn varint(self: *Writer, v: u64) void {
        var tmp: [8]u8 = undefined;
        const n = encodeVarint(v, &tmp);
        self.bytes(tmp[0..n]);
    }
};

/// Encodes a variable-length integer of QUIC (RFC 9000, section 16); returns its length.
pub fn encodeVarint(v: u64, out: *[8]u8) usize {
    if (v < 64) {
        out[0] = @intCast(v);
        return 1;
    } else if (v < 16384) {
        std.mem.writeInt(u16, out[0..2], @intCast(0x4000 | v), .big);
        return 2;
    } else if (v < (1 << 30)) {
        std.mem.writeInt(u32, out[0..4], @intCast(0x8000_0000 | v), .big);
        return 4;
    }
    std.mem.writeInt(u64, out[0..8], 0xc000_0000_0000_0000 | v, .big);
    return 8;
}

/// Reads a variable-length integer at `p`, null if the buffer is too short.
pub fn readVarint(buf: []const u8, p: *usize) ?u64 {
    if (p.* >= buf.len) return null;
    const len = @as(usize, 1) << @intCast(buf[p.*] >> 6);
    if (buf.len - p.* < len) return null;
    var v: u64 = buf[p.*] & 0x3f;
    for (buf[p.* + 1 ..][0 .. len - 1]) |b| v = (v << 8) | b;
    p.* += len;
    return v;
}

fn putVarint(out: *std.ArrayList(u8), v: u64) error{OutOfMemory}!void {
    var tmp: [8]u8 = undefined;
    const n = encodeVarint(v, &tmp);
    try out.appendSlice(gpa, tmp[0..n]);
}

fn putParam(out: *std.ArrayList(u8), id: u64, value: u64) error{OutOfMemory}!void {
    var tmp: [8]u8 = undefined;
    const n = encodeVarint(value, &tmp);
    try putVarint(out, id);
    try putVarint(out, n);
    try out.appendSlice(gpa, tmp[0..n]);
}

/// The full packet number of a truncated one (RFC 9000, appendix A.3).
fn decodePn(largest: ?u64, truncated: u64, bits: usize) u64 {
    const expected = if (largest) |l| l + 1 else 0;
    const win = @as(u64, 1) << @intCast(bits);
    const hwin = win / 2;
    const mask = win - 1;
    const candidate = (expected & ~mask) | truncated;
    if (candidate + hwin <= expected and candidate < (@as(u64, 1) << 62) - win) return candidate + win;
    if (candidate > expected + hwin and candidate >= win) return candidate - win;
    return candidate;
}

test "quic: varints and packet numbers" {
    var tmp: [8]u8 = undefined;
    for ([_]u64{ 0, 63, 64, 16383, 16384, (1 << 30) - 1, 1 << 30, 151288809941952652 }) |v| {
        const n = encodeVarint(v, &tmp);
        var p: usize = 0;
        try std.testing.expectEqual(v, readVarint(tmp[0..n], &p).?);
        try std.testing.expectEqual(n, p);
    }
    // RFC 9000, appendix A.3
    try std.testing.expectEqual(@as(u64, 0xa82f9b32), decodePn(0xa82f30ea, 0x9b32, 16));
    try std.testing.expectEqual(@as(u64, 0), decodePn(null, 0, 32));
}

test "quic: the receive ring grows on demand and keeps its bytes" {
    var c: Conn = .{ .tls = undefined, .debug = false };
    defer if (c.rx.len > 0) gpa.free(c.rx);
    // Bytes that wrap around the end of the ring
    c.rx_read = 1000;
    try c.growRx(c.rx_read + 700);
    try std.testing.expectEqual(RX_MIN, c.rx.len);
    for (0..700) |i| c.rx[@intCast((c.rx_read + i) % c.rx.len)] = @truncate(i);
    try c.growRx(c.rx_read + 700); // fits: unchanged
    try std.testing.expectEqual(RX_MIN, c.rx.len);
    try c.growRx(c.rx_read + 3000);
    try std.testing.expectEqual(4096, c.rx.len);
    for (0..700) |i| try std.testing.expectEqual(@as(u8, @truncate(i)), c.rx[@intCast((c.rx_read + i) % c.rx.len)]);
    // Never more than the stream window, which flow control keeps the peer within
    try c.growRx(c.rx_read + STREAM_WINDOW);
    try std.testing.expectEqual(STREAM_WINDOW, c.rx.len);
    for (0..700) |i| try std.testing.expectEqual(@as(u8, @truncate(i)), c.rx[@intCast((c.rx_read + i) % c.rx.len)]);
}
