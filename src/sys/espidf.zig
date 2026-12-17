//! The platform layer for the ESP-IDF (Xtensa and RISC-V chips): newlib, lwIP and the VFS of the IDF, all of which
//! are linked by the IDF at the end. Nothing here is available to Zig's `std.c`, because Zig sees a `freestanding`
//! target, so everything is declared by hand. The values are those of lwIP and of newlib in ESP-IDF v6.1 (they were
//! printed with the preprocessor of the toolchain).
//!
//! This file and `posix.zig` offer the same declarations, `../sys.zig` re-exports them.

pub const is_linux = false;
pub const is_darwin = false;

// ---------------------------------------------------------------------------------------------------------------
// Types (lwIP's <lwip/sockets.h>, newlib's <sys/_timeval.h>; time_t is 64 bit since ESP-IDF v5)

pub const socklen_t = u32;
pub const sa_family_t = u8;
pub const time_t = i64;

pub const sockaddr = extern struct {
    len: u8,
    family: sa_family_t,
    data: [14]u8,
};
pub const sockaddr_in = extern struct {
    len: u8 = @sizeOf(sockaddr_in),
    family: sa_family_t = AF_INET,
    port: u16,
    addr: u32,
    zero: [8]u8 = @splat(0),
};
pub const sockaddr_in6 = extern struct {
    len: u8 = @sizeOf(sockaddr_in6),
    family: sa_family_t = AF_INET6,
    port: u16,
    flowinfo: u32,
    addr: [16]u8,
    scope_id: u32,
};
pub const sockaddr_storage = extern struct {
    len: u8,
    family: sa_family_t,
    data1: [2]u8,
    data2: [3]u32,
    data3: [3]u32,
};
pub const sockaddr_has_len = true;

/// lwIP's <lwip/netdb.h>
pub const addrinfo = extern struct {
    flags: c_int,
    family: c_int,
    socktype: c_int,
    protocol: c_int,
    addrlen: socklen_t,
    addr: ?*sockaddr,
    canonname: ?[*:0]u8,
    next: ?*addrinfo,
};

pub const iovec = extern struct {
    base: [*]u8,
    len: usize,
};
pub const iovec_const = extern struct {
    base: [*]const u8,
    len: usize,
};
pub const msghdr = extern struct {
    name: ?*sockaddr,
    namelen: socklen_t,
    iov: [*]iovec,
    iovlen: c_int,
    control: ?*anyopaque,
    controllen: socklen_t,
    flags: c_int,
};
pub const msghdr_const = extern struct {
    name: ?*const sockaddr,
    namelen: socklen_t,
    iov: [*]const iovec_const,
    iovlen: c_int,
    control: ?*const anyopaque,
    controllen: socklen_t,
    flags: c_int,
};
pub const cmsghdr = extern struct {
    len: socklen_t,
    level: c_int,
    type: c_int,
};
pub const pollfd = extern struct {
    fd: c_int,
    events: i16,
    revents: i16 = 0,
};
pub const timespec = extern struct {
    sec: time_t,
    nsec: c_long,
};
pub const timeval = extern struct {
    sec: time_t,
    usec: c_long,
};

// ---------------------------------------------------------------------------------------------------------------
// Constants

pub const AF_INET: c_int = 2;
pub const AF_INET6: c_int = 10;
pub const AF_UNSPEC: c_int = 0;
pub const SOCK_DGRAM: c_int = 2;
pub const SOCK_RAW: c_int = 3;
pub const SOCK_STREAM: c_int = 1;
pub const IPPROTO_TCP: c_int = 6;
pub const TCP_NODELAY: c_int = 1;
/// lwIP has no signals.
pub const SO_NOSIGPIPE: c_int = 0;
pub const MSG_NOSIGNAL: c_int = 0;
pub const SOL_SOCKET: c_int = 0xfff;
pub const SO_ERROR: c_int = 0x1007;
pub const SO_RCVTIMEO: c_int = 0x1006;
pub const SO_SNDTIMEO: c_int = 0x1005;
pub const IPPROTO_IP: c_int = 0;
pub const IPPROTO_IPV6: c_int = 41;
pub const IPPROTO_UDP: c_int = 17;
pub const IPV6_V6ONLY: c_int = 27;

pub const MSG_PEEK: c_int = 0x01;
pub const MSG_DONTWAIT: c_int = 0x08;
pub const MSG_TRUNC: c_int = 0x04;
pub const MSG_CTRUNC: c_int = 0x08;
pub const MSG_MORE: c_int = 0x10;
/// Flags that lwIP does not have: 0, a flag that cannot be set.
pub const MSG_CONFIRM: c_int = 0;
pub const MSG_ERRQUEUE: c_int = 0;

pub const POLLIN: i16 = 1 << 0;
pub const POLLOUT: i16 = 1 << 3;
pub const POLLERR: i16 = 1 << 5;
pub const POLLHUP: i16 = 1 << 6;
pub const POLLNVAL: i16 = 1 << 7;

pub const CLOCK_REALTIME: c_int = 1;
pub const CLOCK_MONOTONIC: c_int = 4;

pub const EPERM: c_int = 1;
pub const ENOENT: c_int = 2;
pub const EINTR: c_int = 4;
pub const EBADF: c_int = 9;
pub const EAGAIN: c_int = 11;
pub const EWOULDBLOCK: c_int = 11;
pub const ENOMEM: c_int = 12;
pub const EACCES: c_int = 13;
pub const EFAULT: c_int = 14;
pub const ENODEV: c_int = 19;
pub const EINVAL: c_int = 22;
pub const ERANGE: c_int = 34;
pub const EDESTADDRREQ: c_int = 121;
pub const EMSGSIZE: c_int = 122;
pub const ENOPROTOOPT: c_int = 109;
pub const EPROTONOSUPPORT: c_int = 123;
pub const EOPNOTSUPP: c_int = 95;
pub const EAFNOSUPPORT: c_int = 106;
pub const EADDRINUSE: c_int = 112;
pub const EADDRNOTAVAIL: c_int = 125;
pub const ENOBUFS: c_int = 105;
pub const EISCONN: c_int = 127;
pub const ENOTCONN: c_int = 128;
pub const ETIMEDOUT: c_int = 116;
pub const ECONNREFUSED: c_int = 111;
pub const EINPROGRESS: c_int = 119;

// ---------------------------------------------------------------------------------------------------------------
// Functions: the sockets of lwIP are called by their lwip_ names (the plain names are macros in the headers)

extern fn lwip_socket(domain: c_int, ty: c_int, protocol: c_int) c_int;
extern fn lwip_bind(fd: c_int, addr: *const sockaddr, len: socklen_t) c_int;
extern fn lwip_connect(fd: c_int, addr: *const sockaddr, len: socklen_t) c_int;
extern fn lwip_getsockname(fd: c_int, addr: *sockaddr, len: *socklen_t) c_int;
extern fn lwip_getsockopt(fd: c_int, level: c_int, name: c_int, value: ?*anyopaque, len: *socklen_t) c_int;
extern fn lwip_setsockopt(fd: c_int, level: c_int, name: c_int, value: ?*const anyopaque, len: socklen_t) c_int;
extern fn lwip_send(fd: c_int, buf: [*]const u8, len: usize, flags: c_int) isize;
extern fn lwip_sendto(fd: c_int, buf: [*]const u8, len: usize, flags: c_int, addr: ?*const sockaddr, addrlen: socklen_t) isize;
extern fn lwip_sendmsg(fd: c_int, msg: *const msghdr_const, flags: c_int) isize;
extern fn lwip_recv(fd: c_int, buf: [*]u8, len: usize, flags: c_int) isize;
extern fn lwip_recvfrom(fd: c_int, buf: [*]u8, len: usize, flags: c_int, addr: ?*sockaddr, addrlen: ?*socklen_t) isize;
extern fn lwip_recvmsg(fd: c_int, msg: *msghdr, flags: c_int) isize;
extern fn close(fd: c_int) c_int;
extern fn poll(fds: [*]pollfd, nfds: c_ulong, timeout: c_int) c_int;
extern fn fcntl(fd: c_int, cmd: c_int, ...) c_int;
extern fn ioctl(fd: c_int, request: c_ulong, ...) c_int;
extern fn open(path: [*:0]const u8, flags: c_int, ...) c_int;
extern fn read(fd: c_int, buf: [*]u8, len: usize) isize;
extern fn write(fd: c_int, buf: [*]const u8, len: usize) isize;
extern fn clock_gettime(clock: c_int, ts: *timespec) c_int;
extern fn usleep(us: c_uint) c_int;
extern fn localtime_r(t: *const time_t, tm: *anyopaque) ?*anyopaque;
extern fn __errno() *c_int;
extern fn malloc(size: usize) ?*anyopaque;
extern fn realloc(ptr: ?*anyopaque, size: usize) ?*anyopaque;
extern fn free(ptr: ?*anyopaque) void;
extern fn printf(fmt: [*:0]const u8, ...) c_int;
extern fn strerror(errnum: c_int) [*:0]const u8;

/// The text of an `errno` value (`strerror`).
pub fn strerrorText(code: c_int) [*:0]const u8 {
    return strerror(code);
}

pub fn errno() c_int {
    return __errno().*;
}

pub fn socketFd(domain: c_int, ty: c_int, protocol: c_int) c_int {
    return lwip_socket(domain, ty, protocol);
}
pub fn closeFd(fd: c_int) c_int {
    return close(fd);
}
pub fn bindFd(fd: c_int, addr: *const sockaddr, len: socklen_t) c_int {
    return lwip_bind(fd, addr, len);
}
pub fn connectFd(fd: c_int, addr: *const sockaddr, len: socklen_t) c_int {
    return lwip_connect(fd, addr, len);
}
pub fn getsocknameFd(fd: c_int, addr: *sockaddr, len: *socklen_t) c_int {
    return lwip_getsockname(fd, addr, len);
}
pub fn getsockoptFd(fd: c_int, level: c_int, name: c_int, value: ?*anyopaque, len: *socklen_t) c_int {
    return lwip_getsockopt(fd, level, name, value, len);
}
pub fn setsockoptFd(fd: c_int, level: c_int, name: c_int, value: ?*const anyopaque, len: socklen_t) c_int {
    return lwip_setsockopt(fd, level, name, value, len);
}
pub fn sendFd(fd: c_int, buf: [*]const u8, len: usize, flags: c_int) isize {
    return lwip_send(fd, buf, len, flags);
}
pub fn sendtoFd(fd: c_int, buf: [*]const u8, len: usize, flags: c_int, addr: ?*const sockaddr, addrlen: socklen_t) isize {
    return lwip_sendto(fd, buf, len, flags, addr, addrlen);
}
pub fn sendmsgFd(fd: c_int, msg: *const msghdr_const, flags: c_int) isize {
    return lwip_sendmsg(fd, msg, flags);
}
pub fn recvFd(fd: c_int, buf: [*]u8, len: usize, flags: c_int) isize {
    return lwip_recv(fd, buf, len, flags);
}
pub fn recvfromFd(fd: c_int, buf: [*]u8, len: usize, flags: c_int, addr: ?*sockaddr, addrlen: ?*socklen_t) isize {
    return lwip_recvfrom(fd, buf, len, flags, addr, addrlen);
}
pub fn recvmsgFd(fd: c_int, msg: *msghdr, flags: c_int) isize {
    return lwip_recvmsg(fd, msg, flags);
}
pub fn pollFds(fds: [*]pollfd, nfds: usize, timeout_ms: c_int) c_int {
    return poll(fds, nfds, timeout_ms);
}

pub fn setNonblocking(fd: c_int, on: bool) c_int {
    const F_GETFL = 3;
    const F_SETFL = 4;
    const O_NONBLOCK: c_int = 0x4000; // _FNONBLOCK of newlib
    const flags = fcntl(fd, F_GETFL);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, if (on) flags | O_NONBLOCK else flags & ~O_NONBLOCK);
}

pub fn ioctlFd(fd: c_int, request: c_ulong, arg: *anyopaque) c_int {
    return ioctl(fd, request, arg);
}

pub fn openRead(path: [*:0]const u8) c_int {
    return open(path, 0); // O_RDONLY
}
pub fn openWrite(path: [*:0]const u8) c_int {
    const O_WRONLY = 1;
    const O_CREAT = 0x200;
    const O_TRUNC = 0x400;
    return open(path, O_WRONLY | O_CREAT | O_TRUNC, @as(c_uint, 0o644));
}
pub fn readFd(fd: c_int, buf: [*]u8, len: usize) isize {
    return read(fd, buf, len);
}
pub fn writeFd(fd: c_int, buf: [*]const u8, len: usize) isize {
    return write(fd, buf, len);
}

pub fn clockGettime(clock: c_int, ts: *timespec) c_int {
    return clock_gettime(clock, ts);
}
pub fn sleepNs(ns: u64) void {
    _ = usleep(@intCast(@min(ns / 1000, 0xffff_ffff)));
}

pub fn localtimeFields(t: i64, out: *[6]c_int) bool {
    var buf: [16]u64 = undefined;
    const tt: time_t = t;
    if (localtime_r(&tt, &buf) == null) return false;
    const ints: [*]const c_int = @ptrCast(&buf);
    for (out, 0..) |*o, i| o.* = ints[i];
    return true;
}

pub fn mallocRaw(size: usize) ?*anyopaque {
    return malloc(size);
}
pub fn reallocRaw(ptr: ?*anyopaque, size: usize) ?*anyopaque {
    return realloc(ptr, size);
}
pub fn freeRaw(ptr: ?*anyopaque) void {
    free(ptr);
}

pub fn putStdout(s: [*:0]const u8) void {
    _ = printf("%s", s);
}
pub fn putStderr(s: []const u8) void {
    _ = write(2, s.ptr, s.len);
}

extern fn lwip_getaddrinfo(host: [*:0]const u8, service: [*:0]const u8, hints: *const addrinfo, result: *?*addrinfo) c_int;
extern fn lwip_freeaddrinfo(result: *addrinfo) void;

/// `getaddrinfo` of lwIP (its DNS client), see `posix.zig`.
pub fn getaddrinfoRaw(host: [*:0]const u8, service: [*:0]const u8, family: c_int, socktype: c_int, numeric_host: bool, result: *?*addrinfo) c_int {
    const AI_NUMERICHOST = 0x04;
    const AI_NUMERICSERV = 0x08;
    const hints: addrinfo = .{
        .flags = AI_NUMERICSERV | (if (numeric_host) @as(c_int, AI_NUMERICHOST) else 0),
        .family = family,
        .socktype = socktype,
        .protocol = 0,
        .addrlen = 0,
        .addr = null,
        .canonname = null,
        .next = null,
    };
    result.* = null;
    return lwip_getaddrinfo(host, service, &hints, result);
}
pub fn freeaddrinfoRaw(result: *addrinfo) void {
    lwip_freeaddrinfo(result);
}
/// What an error of `getaddrinfo` means, see `posix.zig` (EAI_NONAME 200, EAI_FAIL 202 and EAI_MEMORY 203 of lwIP).
pub fn lookupStatus(code: c_int) enum { unknown_name, out_of_memory, failed } {
    return switch (code) {
        200, 202 => .unknown_name,
        203 => .out_of_memory,
        else => .failed,
    };
}

/// No environment on the ESP32.
pub fn getenv(name: [*:0]const u8) ?[*:0]const u8 {
    _ = name;
    return null;
}

/// TLS with the mbedTLS of ESP-IDF and its certificate bundle, through esp32/components/scion_tls/scion_tls.c: the
/// functions return 0 or more, or the negative codes of `TLS_WANT_READ` & co., or a negative SCION_ERR code.
pub const idf_tls = struct {
    pub const WANT_READ = -1001;
    pub const WANT_WRITE = -1002;
    pub const CLOSE_NOTIFY = -1003;
    pub extern fn scion_tls_config_new(ca_pem: ?[*]const u8, ca_pem_len: usize, config: *?*anyopaque) c_int;
    pub extern fn scion_tls_config_free(config: ?*anyopaque) void;
    pub extern fn scion_tls_new(config: *anyopaque, fd: c_int, hostname: [*:0]const u8, ssl: *?*anyopaque) c_int;
    pub extern fn scion_tls_handshake(ssl: *anyopaque) c_int;
    pub extern fn scion_tls_write(ssl: *anyopaque, buf: [*]const u8, len: usize) c_int;
    pub extern fn scion_tls_read(ssl: *anyopaque, buf: [*]u8, len: usize) c_int;
    pub extern fn scion_tls_free(ssl: ?*anyopaque) void;
};

/// The cryptography with the mbedTLS (PSA) of ESP-IDF, through esp32/components/scion_crypto/scion_crypto.c: hashes,
/// ECDSA signatures, AES-128-GCM, AES and X25519. The functions return 0 or more, or a negative code.
pub const idf_crypto = struct {
    /// A part of a message.
    pub const Part = extern struct { ptr: [*]const u8, len: usize };
    /// Hashes the parts into out with SHA-256, SHA-384 or SHA-512 (`cert.HashAlg`): the length of the digest, or -1.
    pub extern fn scion_crypto_hash(alg: c_int, parts: [*]const Part, n: usize, out: *[64]u8) c_int;
    /// Verifies an ECDSA signature (r and s) of a digest with a key of P-256 or P-384 (bits), its uncompressed point:
    /// 0 if it is valid, -1 if the key is invalid, -2 if the signature is.
    pub extern fn scion_crypto_ecdsa_verify(
        bits: usize,
        alg: c_int,
        key: [*]const u8,
        key_len: usize,
        digest: [*]const u8,
        digest_len: usize,
        signature: [*]const u8,
        signature_len: usize,
    ) c_int;
    /// AES-128-GCM in place, encrypt != 0 writes the tag, otherwise it is checked: 0, -1 if mbedTLS fails, -2 if the
    /// data does not authenticate.
    pub extern fn scion_crypto_aes128_gcm(
        encrypt: c_int,
        key: *const [16]u8,
        nonce: *const [12]u8,
        ad: [*]const u8,
        ad_len: usize,
        data: [*]u8,
        len: usize,
        tag: *[16]u8,
    ) c_int;
    /// Encrypts one block with AES-128: 0 or -1.
    pub extern fn scion_crypto_aes128_block(key: *const [16]u8, in: *const [16]u8, out: *[16]u8) c_int;
    /// X25519: the public key of the secret key (peer null) or the shared secret with the peer, 0 or -1.
    pub extern fn scion_crypto_x25519(secret: *const [32]u8, peer: ?*const [32]u8, out: *[32]u8) c_int;
};

/// No resolver for DNS records on the ESP32 (the bootstrapper is not built there); `getaddrinfoRaw` looks up hosts.
pub const has_dns = false;

// The directories of the VFS (dirent.h of newlib in the ESP-IDF: ino_t is an unsigned short).
const dirent = extern struct {
    ino: u16,
    type: u8,
    name: [256]u8,
};
extern fn opendir(name: [*:0]const u8) ?*anyopaque;
extern fn readdir(dir: *anyopaque) ?*dirent;
extern fn closedir(dir: *anyopaque) c_int;

pub fn openDir(path: [*:0]const u8) ?*anyopaque {
    return opendir(path);
}
pub fn readDirName(dir: *anyopaque) ?[*:0]const u8 {
    const entry = readdir(dir) orelse return null;
    return @ptrCast(&entry.name);
}
pub fn closeDir(dir: *anyopaque) void {
    _ = closedir(dir);
}

extern fn esp_fill_random(buf: *anyopaque, len: usize) void;

/// Fills a buffer with random bytes of the hardware random number generator (secure while the radio is on).
pub fn fillRandom(buf: []u8) void {
    if (buf.len > 0) esp_fill_random(buf.ptr, buf.len);
}
