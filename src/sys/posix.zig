//! The platform layer for Linux and macOS: the C library of the host through `std.c`.
//!
//! This file and `espidf.zig` offer the same declarations, `../sys.zig` re-exports them.

const std = @import("std");
const builtin = @import("builtin");
const c = std.c;

pub const is_linux = builtin.os.tag == .linux;
pub const is_darwin = builtin.os.tag.isDarwin();

comptime {
    if (!is_linux and !is_darwin) @compileError("zsnet supports Linux, macOS and the ESP-IDF only");
}

// ---------------------------------------------------------------------------------------------------------------
// Types. The fields are the ones of `std.c`: name, namelen, iov, iovlen, control, controllen, flags for msghdr,
// len, level, type for cmsghdr (`len` is a usize on Linux with glibc, a u32 otherwise: always cast), sec/nsec for
// timespec, family/port/addr/... for the socket addresses (`len` exists on macOS only).

pub const socklen_t = c.socklen_t;
pub const sa_family_t = c.sa_family_t;
pub const sockaddr = c.sockaddr;
pub const sockaddr_in = c.sockaddr.in;
pub const sockaddr_in6 = c.sockaddr.in6;
pub const sockaddr_storage = c.sockaddr.storage;

pub const addrinfo = c.addrinfo;
/// Whether the socket addresses start with a length byte (the BSD family).
pub const sockaddr_has_len = is_darwin;
pub const iovec = c.iovec;
pub const iovec_const = std.posix.iovec_const;
pub const msghdr = c.msghdr;
pub const msghdr_const = c.msghdr_const;
pub const cmsghdr = c.cmsghdr;
pub const pollfd = c.pollfd;
pub const timespec = c.timespec;
pub const timeval = c.timeval;
pub const time_t = c.time_t;

// ---------------------------------------------------------------------------------------------------------------
// Constants

pub const AF_INET: c_int = c.AF.INET;
pub const AF_INET6: c_int = c.AF.INET6;
pub const AF_UNSPEC: c_int = c.AF.UNSPEC;
pub const SOCK_DGRAM: c_int = c.SOCK.DGRAM;
pub const SOCK_RAW: c_int = c.SOCK.RAW;
pub const SOCK_STREAM: c_int = c.SOCK.STREAM;
pub const IPPROTO_TCP: c_int = c.IPPROTO.TCP;
pub const TCP_NODELAY: c_int = c.TCP.NODELAY;
pub const SO_NOSIGPIPE: c_int = if (is_darwin) 0x1022 else 0;
pub const MSG_NOSIGNAL: c_int = if (is_linux) c.MSG.NOSIGNAL else 0;
pub const SOL_SOCKET: c_int = c.SOL.SOCKET;
pub const SO_ERROR: c_int = c.SO.ERROR;
pub const SO_RCVTIMEO: c_int = c.SO.RCVTIMEO;
pub const SO_SNDTIMEO: c_int = c.SO.SNDTIMEO;
pub const IPPROTO_IP: c_int = c.IPPROTO.IP;
pub const IPPROTO_IPV6: c_int = c.IPPROTO.IPV6;
pub const IPPROTO_UDP: c_int = c.IPPROTO.UDP;
pub const IPV6_V6ONLY: c_int = c.IPV6.V6ONLY;

pub const MSG_PEEK: c_int = c.MSG.PEEK;
pub const MSG_DONTWAIT: c_int = c.MSG.DONTWAIT;
pub const MSG_TRUNC: c_int = c.MSG.TRUNC;
pub const MSG_CTRUNC: c_int = c.MSG.CTRUNC;
/// Linux only, 0 (a flag that cannot be set) elsewhere.
pub const MSG_MORE: c_int = if (is_linux) c.MSG.MORE else 0;
pub const MSG_CONFIRM: c_int = if (is_linux) c.MSG.CONFIRM else 0;
pub const MSG_ERRQUEUE: c_int = if (is_linux) c.MSG.ERRQUEUE else 0;

pub const POLLIN: i16 = c.POLL.IN;
pub const POLLOUT: i16 = c.POLL.OUT;
pub const POLLERR: i16 = c.POLL.ERR;
pub const POLLHUP: i16 = c.POLL.HUP;
pub const POLLNVAL: i16 = c.POLL.NVAL;

pub const CLOCK_REALTIME: c_int = @intFromEnum(c.CLOCK.REALTIME);
pub const CLOCK_MONOTONIC: c_int = @intFromEnum(c.CLOCK.MONOTONIC);

const E = c.E;
pub const EPERM: c_int = @intFromEnum(E.PERM);
pub const ENOENT: c_int = @intFromEnum(E.NOENT);
pub const EINTR: c_int = @intFromEnum(E.INTR);
pub const EBADF: c_int = @intFromEnum(E.BADF);
pub const EAGAIN: c_int = @intFromEnum(E.AGAIN);
pub const EWOULDBLOCK: c_int = @intFromEnum(E.AGAIN);
pub const ENOMEM: c_int = @intFromEnum(E.NOMEM);
pub const EACCES: c_int = @intFromEnum(E.ACCES);
pub const EFAULT: c_int = @intFromEnum(E.FAULT);
pub const ENODEV: c_int = @intFromEnum(E.NODEV);
pub const EINVAL: c_int = @intFromEnum(E.INVAL);
pub const ERANGE: c_int = @intFromEnum(E.RANGE);
pub const EDESTADDRREQ: c_int = @intFromEnum(E.DESTADDRREQ);
pub const EMSGSIZE: c_int = @intFromEnum(E.MSGSIZE);
pub const ENOPROTOOPT: c_int = @intFromEnum(E.NOPROTOOPT);
pub const EPROTONOSUPPORT: c_int = @intFromEnum(E.PROTONOSUPPORT);
pub const EOPNOTSUPP: c_int = @intFromEnum(E.OPNOTSUPP);
pub const EAFNOSUPPORT: c_int = @intFromEnum(E.AFNOSUPPORT);
pub const EADDRINUSE: c_int = @intFromEnum(E.ADDRINUSE);
pub const EADDRNOTAVAIL: c_int = @intFromEnum(E.ADDRNOTAVAIL);
pub const ENOBUFS: c_int = @intFromEnum(E.NOBUFS);
pub const EISCONN: c_int = @intFromEnum(E.ISCONN);
pub const ENOTCONN: c_int = @intFromEnum(E.NOTCONN);
pub const ETIMEDOUT: c_int = @intFromEnum(E.TIMEDOUT);
pub const ECONNREFUSED: c_int = @intFromEnum(E.CONNREFUSED);
pub const EINPROGRESS: c_int = @intFromEnum(E.INPROGRESS);

// ---------------------------------------------------------------------------------------------------------------
// Functions: the C library, with `c_int`s and without the enums of std.c

extern "c" fn socket(domain: c_int, ty: c_int, protocol: c_int) c_int;
extern "c" fn close(fd: c_int) c_int;
extern "c" fn bind(fd: c_int, addr: *const sockaddr, len: socklen_t) c_int;
extern "c" fn connect(fd: c_int, addr: *const sockaddr, len: socklen_t) c_int;
extern "c" fn getsockname(fd: c_int, addr: *sockaddr, len: *socklen_t) c_int;
extern "c" fn getsockopt(fd: c_int, level: c_int, name: c_int, value: ?*anyopaque, len: *socklen_t) c_int;
extern "c" fn setsockopt(fd: c_int, level: c_int, name: c_int, value: ?*const anyopaque, len: socklen_t) c_int;
extern "c" fn send(fd: c_int, buf: [*]const u8, len: usize, flags: c_int) isize;
extern "c" fn sendto(fd: c_int, buf: [*]const u8, len: usize, flags: c_int, addr: ?*const sockaddr, addrlen: socklen_t) isize;
extern "c" fn sendmsg(fd: c_int, msg: *const msghdr_const, flags: c_int) isize;
extern "c" fn recv(fd: c_int, buf: [*]u8, len: usize, flags: c_int) isize;
extern "c" fn recvfrom(fd: c_int, buf: [*]u8, len: usize, flags: c_int, addr: ?*sockaddr, addrlen: ?*socklen_t) isize;
extern "c" fn recvmsg(fd: c_int, msg: *msghdr, flags: c_int) isize;
extern "c" fn poll(fds: [*]pollfd, nfds: usize, timeout: c_int) c_int;
extern "c" fn fcntl(fd: c_int, cmd: c_int, ...) c_int;
extern "c" fn ioctl(fd: c_int, request: c_ulong, ...) c_int;
extern "c" fn open(path: [*:0]const u8, flags: c_int, ...) c_int;
extern "c" fn read(fd: c_int, buf: [*]u8, len: usize) isize;
extern "c" fn write(fd: c_int, buf: [*]const u8, len: usize) isize;
extern "c" fn clock_gettime(clock: c_int, ts: *timespec) c_int;
extern "c" fn nanosleep(req: *const timespec, rem: ?*timespec) c_int;
extern "c" fn localtime_r(t: *const time_t, tm: *anyopaque) ?*anyopaque;
extern "c" fn gethostname(name: [*]u8, len: usize) c_int;
extern "c" fn malloc(size: usize) ?*anyopaque;
extern "c" fn realloc(ptr: ?*anyopaque, size: usize) ?*anyopaque;
extern "c" fn free(ptr: ?*anyopaque) void;
extern "c" fn printf(fmt: [*:0]const u8, ...) c_int;
extern "c" fn strerror(errnum: c_int) [*:0]const u8;
extern "c" fn res_query(dname: [*:0]const u8, class: c_int, ty: c_int, answer: [*]u8, anslen: c_int) c_int;
// macOS has the resolver in libresolv with prefixed names
extern "c" fn res_9_query(dname: [*:0]const u8, class: c_int, ty: c_int, answer: [*]u8, anslen: c_int) c_int;

/// The text of an `errno` value (`strerror`).
pub fn strerrorText(code: c_int) [*:0]const u8 {
    return strerror(code);
}

pub fn errno() c_int {
    return c._errno().*;
}

pub fn socketFd(domain: c_int, ty: c_int, protocol: c_int) c_int {
    return socket(domain, ty, protocol);
}
pub fn closeFd(fd: c_int) c_int {
    return close(fd);
}
pub fn bindFd(fd: c_int, addr: *const sockaddr, len: socklen_t) c_int {
    return bind(fd, addr, len);
}
pub fn connectFd(fd: c_int, addr: *const sockaddr, len: socklen_t) c_int {
    return connect(fd, addr, len);
}
pub fn getsocknameFd(fd: c_int, addr: *sockaddr, len: *socklen_t) c_int {
    return getsockname(fd, addr, len);
}
pub fn getsockoptFd(fd: c_int, level: c_int, name: c_int, value: ?*anyopaque, len: *socklen_t) c_int {
    return getsockopt(fd, level, name, value, len);
}
pub fn setsockoptFd(fd: c_int, level: c_int, name: c_int, value: ?*const anyopaque, len: socklen_t) c_int {
    return setsockopt(fd, level, name, value, len);
}
pub fn sendFd(fd: c_int, buf: [*]const u8, len: usize, flags: c_int) isize {
    return send(fd, buf, len, flags);
}
pub fn sendtoFd(fd: c_int, buf: [*]const u8, len: usize, flags: c_int, addr: ?*const sockaddr, addrlen: socklen_t) isize {
    return sendto(fd, buf, len, flags, addr, addrlen);
}
pub fn sendmsgFd(fd: c_int, msg: *const msghdr_const, flags: c_int) isize {
    return sendmsg(fd, msg, flags);
}
pub fn recvFd(fd: c_int, buf: [*]u8, len: usize, flags: c_int) isize {
    return recv(fd, buf, len, flags);
}
pub fn recvfromFd(fd: c_int, buf: [*]u8, len: usize, flags: c_int, addr: ?*sockaddr, addrlen: ?*socklen_t) isize {
    return recvfrom(fd, buf, len, flags, addr, addrlen);
}
pub fn recvmsgFd(fd: c_int, msg: *msghdr, flags: c_int) isize {
    return recvmsg(fd, msg, flags);
}
pub fn pollFds(fds: [*]pollfd, nfds: usize, timeout_ms: c_int) c_int {
    return poll(fds, nfds, timeout_ms);
}

pub fn setNonblocking(fd: c_int, on: bool) c_int {
    const F_GETFL = 3;
    const F_SETFL = 4;
    const O_NONBLOCK: c_int = if (is_linux) 0o4000 else 0x4;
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
    const O_CREAT: c_int = if (is_linux) 0o100 else 0x200;
    const O_TRUNC: c_int = if (is_linux) 0o1000 else 0x400;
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
    var req: timespec = .{ .sec = @intCast(ns / std.time.ns_per_s), .nsec = @intCast(ns % std.time.ns_per_s) };
    while (nanosleep(&req, &req) != 0 and errno() == EINTR) {}
}

/// `localtime_r` into a buffer that is larger than the `struct tm` of any C library; the first six fields are
/// the `int`s tm_sec, tm_min, tm_hour, tm_mday, tm_mon and tm_year everywhere.
pub fn localtimeFields(t: i64, out: *[6]c_int) bool {
    var buf: [16]u64 = undefined;
    const tt: time_t = @intCast(t);
    if (localtime_r(&tt, &buf) == null) return false;
    const ints: [*]const c_int = @ptrCast(&buf);
    for (out, 0..) |*o, i| o.* = ints[i];
    return true;
}

pub fn gethostnameInto(buf: []u8) c_int {
    return gethostname(buf.ptr, buf.len);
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

/// Writes a NUL terminated string to the standard output with the stdio of the C library, so that the output stays in
/// order with what the C programs print with printf.
pub fn putStdout(s: [*:0]const u8) void {
    // The standard output of the unit tests is the pipe of the test runner to `zig build`: what the library prints
    // there at the exit of the tests can break their protocol (`run test` fails with a cut message)
    if (builtin.is_test) {
        const text = std.mem.span(s);
        _ = write(2, text.ptr, text.len);
        return;
    }
    _ = printf("%s", s);
}
/// Writes to the standard error (unbuffered, like stderr).
pub fn putStderr(s: []const u8) void {
    _ = write(2, s.ptr, s.len);
}

/// `getaddrinfo` of the C library, with the flags AI_NUMERICSERV and, if the host is numeric, AI_NUMERICHOST. Returns 0
/// or the error of `getaddrinfo`, see `lookupStatus`.
pub fn getaddrinfoRaw(host: [*:0]const u8, service: [*:0]const u8, family: c_int, socktype: c_int, numeric_host: bool, result: *?*addrinfo) c_int {
    var hints = std.mem.zeroes(addrinfo);
    hints.family = family;
    hints.socktype = socktype;
    hints.flags = .{ .NUMERICSERV = true, .NUMERICHOST = numeric_host };
    result.* = null;
    return @intFromEnum(c.getaddrinfo(host, service, &hints, result));
}
pub fn freeaddrinfoRaw(result: *addrinfo) void {
    c.freeaddrinfo(result);
}
/// What an error of `getaddrinfo` means: the name has no address or cannot be looked up now, memory, or another error.
pub fn lookupStatus(code: c_int) enum { unknown_name, out_of_memory, failed } {
    const e: c.EAI = @enumFromInt(code);
    return switch (e) {
        .AGAIN, .FAIL, .NONAME, .NODATA, .ADDRFAMILY => .unknown_name,
        .MEMORY => .out_of_memory,
        else => .failed,
    };
}

/// The value of an environment variable, or null.
pub fn getenv(name: [*:0]const u8) ?[*:0]const u8 {
    return c.getenv(name);
}

pub const has_dns = true;
/// Resolver query of the C library (`res_query`); returns the length of the answer or -1.
pub fn resQuery(dname: [*:0]const u8, class: c_int, ty: c_int, answer: []u8) c_int {
    const len: c_int = @intCast(@min(answer.len, std.math.maxInt(c_int)));
    return if (is_darwin) res_9_query(dname, class, ty, answer.ptr, len) else res_query(dname, class, ty, answer.ptr, len);
}

/// The entries of a directory (`opendir`/`readdir` of the C library).
pub fn openDir(path: [*:0]const u8) ?*anyopaque {
    return @ptrCast(std.c.opendir(path));
}
/// The name of the next entry, null at the end. Valid until the next call.
pub fn readDirName(dir: *anyopaque) ?[*:0]const u8 {
    const entry = std.c.readdir(@ptrCast(@alignCast(dir))) orelse return null;
    return @ptrCast(&entry.name);
}
pub fn closeDir(dir: *anyopaque) void {
    _ = std.c.closedir(@ptrCast(@alignCast(dir)));
}

extern "c" fn getrandom(buf: [*]u8, len: usize, flags: c_uint) isize;
extern "c" fn arc4random_buf(buf: [*]u8, len: usize) void;

/// Fills a buffer with cryptographically secure random bytes (`getrandom` on Linux, `arc4random_buf` on macOS).
pub fn fillRandom(buf: []u8) void {
    if (is_darwin) return arc4random_buf(buf.ptr, buf.len);
    var rest = buf;
    while (rest.len > 0) {
        const n = getrandom(rest.ptr, rest.len, 0);
        if (n <= 0) continue; // EINTR; getrandom does not fail otherwise for the urandom source
        rest = rest[@intCast(n)..];
    }
}
