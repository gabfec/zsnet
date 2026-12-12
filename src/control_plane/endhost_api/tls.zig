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

//! TLS for an https endhost API (csnet: the mbedTLS part of lib/control_plane/endhost_api/connectrpc.c): TLS 1.2 or 1.3 on
//! the blocking socket of a call, whose timeout fails the handshake or the call, with the server verified for its host
//! name or IP address.
//! On Linux and macOS it is `std.crypto.tls.Client` with a `std.crypto.Certificate.Bundle` of the CA certificates of a
//! PEM file or of the system; on the ESP32 it is the mbedTLS of ESP-IDF with its certificate bundle, through the C
//! functions of esp32/components/scion_tls (`sys.idf_tls`).

const std = @import("std");
const sys = @import("../../sys.zig");
const errors = @import("../../error.zig");
const Error = errors.Error;

const gpa = sys.allocator;

/// The largest file of CA certificates, larger than the bundles of the systems.
const MAX_CA_FILE_SIZE = 16 * 1024 * 1024;

const Impl = if (sys.is_espidf) idf else std_tls;

/// The TLS configuration of an https server, with its trust anchors, which the calls share and do not change.
pub const Config = struct {
    impl: Impl.Config,

    /// Sets up the TLS configuration, which verifies the certificate of the server with the CA certificates of a PEM
    /// file, or else of the system: the file of SSL_CERT_FILE if it is set, or else the first bundle of the system that
    /// exists, or the certificate bundle of ESP-IDF. `error.FileNotFound` if the CA certificates cannot be read,
    /// `error.TlsSetupFail` if none of them is valid, `error.NotSupported` on an ESP32 without the certificate bundle.
    pub fn create(ca_file: ?[]const u8) Error!*Config {
        const config = try gpa.create(Config);
        errdefer gpa.destroy(config);
        config.impl = try Impl.Config.init(ca_file);
        return config;
    }

    pub fn destroy(self: *Config) void {
        self.impl.deinit();
        gpa.destroy(self);
    }
};

/// What `Session.readSome` received.
pub const Received = struct {
    /// The number of bytes, 0 at the end of the connection.
    len: usize,
    /// Whether the server closed the connection without close_notify, which an attacker can do.
    truncated: bool = false,
};

/// A TLS connection on the socket of a call.
pub const Session = struct {
    impl: Impl.Session,

    /// Makes the TLS handshake on the connected socket of a call, which verifies the certificate of the server for
    /// `name` (a host name or an IP address without brackets). `error.ControlServiceConnectFail` if it fails, also after
    /// the timeout of the socket. Free the session with `destroy`.
    pub fn create(config: *Config, fd: c_int, name: []const u8) Error!*Session {
        const session = try gpa.create(Session);
        errdefer gpa.destroy(session);
        try session.impl.init(&config.impl, fd, name);
        return session;
    }

    /// Sends close_notify, best effort, and frees the session.
    pub fn destroy(self: *Session) void {
        self.impl.deinit();
        gpa.destroy(self);
    }

    /// Sends all of `data`, `error.ControlServiceRequestFail` on a failure or after the timeout of the socket.
    pub fn writeAll(self: *Session, data: []const u8) Error!void {
        return self.impl.writeAll(data);
    }

    /// Receives what the server sends next into `buf`, which is not empty. `error.ControlServiceRequestFail` on a
    /// failure or after the timeout of the socket.
    pub fn read(self: *Session, buf: []u8) Error!Received {
        return self.impl.read(buf);
    }
};

/// Reads a PEM file of CA certificates, see `Config.create`: `error.FileNotFound` if it cannot be read.
fn readCaFile(path: []const u8) Error![]u8 {
    return sys.readFile(path) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.FileNotFound,
    };
}

/// The bundles of CA certificates of the systems, see the root_*.go files of the crypto/x509 package of Go.
const system_ca_files = [_][]const u8{
    "/etc/ssl/certs/ca-certificates.crt", // Debian, Ubuntu, Gentoo, Arch
    "/etc/pki/tls/certs/ca-bundle.crt", // Fedora, RHEL 6
    "/etc/ssl/ca-bundle.pem", // openSUSE
    "/etc/pki/tls/cacert.pem", // OpenELEC
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // CentOS, RHEL 7
    "/etc/ssl/cert.pem", // Alpine, macOS, FreeBSD, OpenBSD
    "/usr/local/etc/ssl/cert.pem", // FreeBSD
    "/usr/local/share/certs/ca-root-nss.crt", // FreeBSD
};

// ---------------------------------------------------------------------------------------------------------------
// std.crypto.tls (Linux, macOS)

const std_tls = struct {
    const Client = std.crypto.tls.Client;
    const Bundle = std.crypto.Certificate.Bundle;
    const Reader = std.Io.Reader;
    const Writer = std.Io.Writer;

    const Config = struct {
        bundle: Bundle = .empty,
        // The client locks the bundle while it verifies a certificate, which never waits here (single threaded)
        lock: std.Io.RwLock = .init,

        fn init(ca_file: ?[]const u8) Error!std_tls.Config {
            var config: std_tls.Config = .{};
            errdefer config.bundle.deinit(gpa);
            if (ca_file) |path| {
                try config.load(path);
            } else if (sys.getenv("SSL_CERT_FILE")) |env| {
                // The file of SSL_CERT_FILE is the only one if it is set
                const path = std.mem.span(env);
                if (path.len > 0) try config.load(path) else try config.loadSystem();
            } else {
                try config.loadSystem();
            }
            return config;
        }

        fn deinit(self: *std_tls.Config) void {
            self.bundle.deinit(gpa);
        }

        // The first bundle of the system that exists
        fn loadSystem(self: *std_tls.Config) Error!void {
            for (system_ca_files) |path| {
                self.load(path) catch |e| switch (e) {
                    error.FileNotFound => continue,
                    else => return e,
                };
                return;
            }
            return error.FileNotFound;
        }

        // Adds the CA certificates of a PEM file. A bundle of a system may have certificates that cannot be parsed,
        // which are left out, but at least one has to be valid.
        fn load(self: *std_tls.Config, path: []const u8) Error!void {
            const pem = try readCaFile(path);
            defer gpa.free(pem);
            if (pem.len > MAX_CA_FILE_SIZE) return error.TlsSetupFail;
            const now = sys.realtime().sec;

            const begin_marker = "-----BEGIN CERTIFICATE-----";
            const end_marker = "-----END CERTIFICATE-----";
            var n_valid: usize = 0;
            var pos: usize = 0;
            while (std.mem.indexOfPos(u8, pem, pos, begin_marker)) |begin| {
                const start = begin + begin_marker.len;
                const end = std.mem.indexOfPos(u8, pem, start, end_marker) orelse break;
                pos = end + end_marker.len;

                // The base64 text without the line breaks
                var encoded: std.ArrayList(u8) = .empty;
                defer encoded.deinit(gpa);
                for (pem[start..end]) |c| {
                    if (c != '\r' and c != '\n' and c != ' ' and c != '\t') try encoded.append(gpa, c);
                }
                const decoder = std.base64.standard.Decoder;
                const der_len = decoder.calcSizeForSlice(encoded.items) catch continue;
                const der_start: u32 = @intCast(self.bundle.bytes.items.len);
                try self.bundle.bytes.ensureUnusedCapacity(gpa, der_len);
                decoder.decode(self.bundle.bytes.unusedCapacitySlice()[0..der_len], encoded.items) catch continue;
                self.bundle.bytes.items.len += der_len;
                self.bundle.parseCert(gpa, der_start, now) catch |e| {
                    if (e == error.OutOfMemory) return error.OutOfMemory;
                    self.bundle.bytes.items.len = der_start;
                    continue;
                };
                n_valid += 1;
            }
            if (n_valid == 0) return error.TlsSetupFail;
        }
    };

    const Session = struct {
        fd: c_int,
        // The flags of the sends, which do not wait once the session ends
        send_flags: c_int = sys.MSG_NOSIGNAL,
        buffers: []u8,
        // The encrypted streams on the socket
        input: Reader,
        output: Writer,
        client: Client,

        const buffer_len = Client.min_buffer_len;

        fn init(self: *std_tls.Session, config: *std_tls.Config, fd: c_int, name: []const u8) Error!void {
            self.fd = fd;
            self.send_flags = sys.MSG_NOSIGNAL;
            self.buffers = try gpa.alloc(u8, 4 * buffer_len);
            errdefer gpa.free(self.buffers);
            self.input = .{ .vtable = &.{ .stream = socketStream, .readVec = socketReadVec }, .buffer = self.buffers[0..buffer_len], .seek = 0, .end = 0 };
            self.output = .{ .vtable = &.{ .drain = socketDrain }, .buffer = self.buffers[buffer_len..][0..buffer_len] };

            var entropy: [Client.Options.entropy_len]u8 = undefined;
            sys.fillRandom(&entropy);
            const now = sys.realtime();
            // TLS 1.2 or 1.3, and the certificate of the server has to be valid for its name
            self.client = Client.init(&self.input, &self.output, .{
                .host = .{ .explicit = name },
                .ca = .{ .bundle = .{ .gpa = gpa, .io = std.Io.failing, .lock = &config.lock, .bundle = &config.bundle } },
                .read_buffer = self.buffers[2 * buffer_len ..][0..buffer_len],
                .write_buffer = self.buffers[3 * buffer_len ..][0..buffer_len],
                .entropy = &entropy,
                .realtime_now = .fromNanoseconds(@as(i96, now.sec) * std.time.ns_per_s + now.nsec),
            }) catch return error.ControlServiceConnectFail;
        }

        fn deinit(self: *std_tls.Session) void {
            // Best effort, without waiting for the socket
            self.send_flags |= sys.MSG_DONTWAIT;
            self.client.end() catch {};
            self.output.flush() catch {};
            gpa.free(self.buffers);
        }

        fn writeAll(self: *std_tls.Session, data: []const u8) Error!void {
            self.client.writer.writeAll(data) catch return error.ControlServiceRequestFail;
            self.client.writer.flush() catch return error.ControlServiceRequestFail;
            self.output.flush() catch return error.ControlServiceRequestFail;
        }

        fn read(self: *std_tls.Session, buf: []u8) Error!Received {
            const r = &self.client.reader;
            // A record may have no application data, a ticket of TLS 1.3 for example
            while (r.bufferedLen() == 0) {
                r.fillMore() catch |e| switch (e) {
                    error.EndOfStream => return .{ .len = 0 },
                    error.ReadFailed => {
                        // The server closed the connection without close_notify
                        if (self.client.read_err != null and self.client.read_err.? == error.TlsConnectionTruncated) return .{ .len = 0, .truncated = true };
                        return error.ControlServiceRequestFail;
                    },
                };
            }
            const n = @min(r.bufferedLen(), buf.len);
            @memcpy(buf[0..n], r.buffered()[0..n]);
            r.toss(n);
            return .{ .len = n };
        }

        // Reads from the socket into the buffer of the input, again after a signal
        fn fillInput(r: *Reader) Reader.Error!void {
            const self: *std_tls.Session = @alignCast(@fieldParentPtr("input", r));
            if (r.end == r.buffer.len) {
                const rest = r.end - r.seek;
                std.mem.copyForwards(u8, r.buffer[0..rest], r.buffer[r.seek..r.end]);
                r.seek = 0;
                r.end = rest;
            }
            const room = r.buffer[r.end..];
            while (true) {
                const n = sys.recvFd(self.fd, room.ptr, room.len, 0);
                if (n < 0 and sys.errno() == sys.EINTR) continue;
                if (n < 0) return error.ReadFailed;
                if (n == 0) return error.EndOfStream;
                r.end += @intCast(n);
                return;
            }
        }

        fn socketStream(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
            _ = w;
            _ = limit;
            try fillInput(r);
            return 0;
        }

        fn socketReadVec(r: *Reader, data: [][]u8) Reader.Error!usize {
            _ = data;
            try fillInput(r);
            return 0;
        }

        // Sends all of the data on the socket, again after a signal
        fn sendAll(self: *std_tls.Session, data: []const u8) Writer.Error!void {
            var rest = data;
            while (rest.len > 0) {
                const n = sys.sendFd(self.fd, rest.ptr, rest.len, self.send_flags);
                if (n < 0 and sys.errno() == sys.EINTR) continue;
                if (n <= 0) return error.WriteFailed;
                rest = rest[@intCast(n)..];
            }
        }

        // Sends the buffer of the output and the data
        fn socketDrain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
            const self: *std_tls.Session = @alignCast(@fieldParentPtr("output", w));
            try self.sendAll(w.buffered());
            w.end = 0;
            var n: usize = 0;
            for (data[0 .. data.len - 1]) |d| {
                try self.sendAll(d);
                n += d.len;
            }
            for (0..splat) |_| {
                try self.sendAll(data[data.len - 1]);
                n += data[data.len - 1].len;
            }
            return n;
        }
    };
};

// ---------------------------------------------------------------------------------------------------------------
// mbedTLS of ESP-IDF (esp32/components/scion_tls/scion_tls.c)

const idf = struct {
    const c = sys.idf_tls;

    fn check(ret: c_int) Error!c_int {
        if (ret >= 0) return ret;
        return errors.fromCode(ret) orelse error.Generic;
    }

    const Config = struct {
        handle: *anyopaque,

        fn init(ca_file: ?[]const u8) Error!idf.Config {
            var handle: ?*anyopaque = null;
            if (ca_file) |path| {
                const pem = try readCaFile(path);
                defer gpa.free(pem);
                if (pem.len > MAX_CA_FILE_SIZE) return error.TlsSetupFail;
                // mbedTLS wants PEM data with its terminating NUL
                const pem_z = try gpa.alloc(u8, pem.len + 1);
                defer gpa.free(pem_z);
                @memcpy(pem_z[0..pem.len], pem);
                pem_z[pem.len] = 0;
                _ = try check(c.scion_tls_config_new(pem_z.ptr, pem_z.len, &handle));
            } else {
                // The certificate bundle of ESP-IDF
                _ = try check(c.scion_tls_config_new(null, 0, &handle));
            }
            return .{ .handle = handle.? };
        }

        fn deinit(self: *idf.Config) void {
            c.scion_tls_config_free(self.handle);
        }
    };

    const Session = struct {
        ssl: ?*anyopaque = null,

        // Whether mbedTLS is to be called again, after an interrupted send or receive
        fn again(ret: c_int) bool {
            return ret == c.WANT_READ or ret == c.WANT_WRITE;
        }

        fn init(self: *idf.Session, config: *idf.Config, fd: c_int, name: []const u8) Error!void {
            self.* = .{};
            const name_z = try gpa.allocSentinel(u8, name.len, 0);
            defer gpa.free(name_z);
            @memcpy(name_z, name);
            _ = try check(c.scion_tls_new(config.handle, fd, name_z, &self.ssl));
            errdefer c.scion_tls_free(self.ssl);
            while (true) {
                const ret = c.scion_tls_handshake(self.ssl.?);
                if (ret == 0) return;
                if (ret == errors.code(error.OutOfMemory)) return error.OutOfMemory;
                if (!again(ret)) return error.ControlServiceConnectFail;
            }
        }

        fn deinit(self: *idf.Session) void {
            // Sends close_notify, best effort
            c.scion_tls_free(self.ssl);
        }

        fn writeAll(self: *idf.Session, data: []const u8) Error!void {
            var rest = data;
            while (rest.len > 0) {
                // After WANT_READ or WANT_WRITE, mbedTLS is called again with the same data
                const ret = c.scion_tls_write(self.ssl.?, rest.ptr, rest.len);
                if (ret > 0) {
                    rest = rest[@intCast(ret)..];
                } else if (!again(ret)) {
                    return error.ControlServiceRequestFail;
                }
            }
        }

        fn read(self: *idf.Session, buf: []u8) Error!Received {
            while (true) {
                const ret = c.scion_tls_read(self.ssl.?, buf.ptr, buf.len);
                if (ret > 0) return .{ .len = @intCast(ret) };
                // The end of the connection, without close_notify, which an attacker can do
                if (ret == 0) return .{ .len = 0, .truncated = true };
                if (ret == c.CLOSE_NOTIFY) return .{ .len = 0 };
                if (!again(ret)) return error.ControlServiceRequestFail;
            }
        }
    };
};
