//! The platform layer: the ONLY file of the library (together with `sys/*.zig`) that knows on which system it runs.
//!
//! Three backends offer the same declarations (types, constants and thin functions, see `sys/posix.zig` for the
//! reference):
//!
//!   * Linux     `sys/posix.zig` + `sys/linux_ext.zig` (error queue, kernel timestamps)
//!   * macOS     `sys/posix.zig`
//!   * ESP-IDF   `sys/espidf.zig` (lwIP, newlib, VFS of the IDF, selected by the `freestanding` target)
//!
//! The functions return the raw results of the C library (-1 and `errno()` on failure); the modules translate them
//! into `Error`s. Everything else in the library is plain Zig on top of this file.

const std = @import("std");
const config = @import("config");
const Error = @import("error.zig").Error;

pub const is_espidf = config.espidf;
const backend = if (is_espidf) @import("sys/espidf.zig") else @import("sys/posix.zig");
pub const is_linux = backend.is_linux;
pub const is_darwin = backend.is_darwin;

/// Linux extras (`SO_TIMESTAMPING`, `sock_extended_err`, ...). Only use them under `if (sys.is_linux)`.
pub const ext = if (is_linux) @import("sys/linux_ext.zig") else struct {};

// ---------------------------------------------------------------------------------------------------------------
// Types
pub const socklen_t = backend.socklen_t;
pub const sa_family_t = backend.sa_family_t;
pub const time_t = backend.time_t;
pub const sockaddr = backend.sockaddr;
pub const sockaddr_in = backend.sockaddr_in;
pub const sockaddr_in6 = backend.sockaddr_in6;
pub const sockaddr_storage = backend.sockaddr_storage;
/// The address of a Unix socket, `void` where there are none (`has_unix_sockets`).
pub const sockaddr_un = backend.sockaddr_un;
/// Whether `sockaddr` and friends start with a `len: u8` field (macOS, ESP-IDF): set it when you build one.
pub const sockaddr_has_len = backend.sockaddr_has_len;
pub const iovec = backend.iovec;
pub const iovec_const = backend.iovec_const;
pub const msghdr = backend.msghdr;
pub const msghdr_const = backend.msghdr_const;
/// `len` is a usize (Linux, glibc) or a u32 (musl, macOS, ESP-IDF): always `@intCast`.
pub const cmsghdr = backend.cmsghdr;
pub const pollfd = backend.pollfd;
pub const timespec = backend.timespec;
pub const timeval = backend.timeval;

// ---------------------------------------------------------------------------------------------------------------
// Constants (the flags that a platform does not have are 0)
pub const AF_INET = backend.AF_INET;
pub const AF_INET6 = backend.AF_INET6;
pub const AF_UNSPEC = backend.AF_UNSPEC;
/// 0 where there are no Unix sockets.
pub const AF_UNIX = backend.AF_UNIX;
/// Whether the platform has Unix sockets (not lwIP).
pub const has_unix_sockets = backend.has_unix_sockets;

comptime {
    // The address of a Unix socket is stored as a `HostAddr`. ESP-IDF has a sys/un.h whose address (110 bytes) does
    // not fit the 28 bytes of lwIP's sockaddr_storage: `espidf.zig` has no Unix sockets.
    if (has_unix_sockets) std.debug.assert(@sizeOf(sockaddr_un) <= @sizeOf(sockaddr_storage));
}
pub const SOCK_DGRAM = backend.SOCK_DGRAM;
pub const SOCK_RAW = backend.SOCK_RAW;
pub const SOCK_STREAM = backend.SOCK_STREAM;
pub const IPPROTO_TCP = backend.IPPROTO_TCP;
pub const TCP_NODELAY = backend.TCP_NODELAY;
/// 0 where a platform has no such option or flag.
pub const SO_NOSIGPIPE = backend.SO_NOSIGPIPE;
pub const MSG_NOSIGNAL = backend.MSG_NOSIGNAL;
pub const SOL_SOCKET = backend.SOL_SOCKET;
pub const SO_ERROR = backend.SO_ERROR;
/// Take a `timeval`.
pub const SO_RCVTIMEO = backend.SO_RCVTIMEO;
pub const SO_SNDTIMEO = backend.SO_SNDTIMEO;
pub const IPPROTO_IP = backend.IPPROTO_IP;
pub const IPPROTO_IPV6 = backend.IPPROTO_IPV6;
pub const IPPROTO_UDP = backend.IPPROTO_UDP;
pub const IPV6_V6ONLY = backend.IPV6_V6ONLY;
pub const MSG_PEEK = backend.MSG_PEEK;
pub const MSG_DONTWAIT = backend.MSG_DONTWAIT;
pub const MSG_TRUNC = backend.MSG_TRUNC;
pub const MSG_CTRUNC = backend.MSG_CTRUNC;
pub const MSG_MORE = backend.MSG_MORE;
pub const MSG_CONFIRM = backend.MSG_CONFIRM;
pub const MSG_ERRQUEUE = backend.MSG_ERRQUEUE;
pub const POLLIN = backend.POLLIN;
pub const POLLOUT = backend.POLLOUT;
pub const POLLERR = backend.POLLERR;
pub const POLLHUP = backend.POLLHUP;
pub const POLLNVAL = backend.POLLNVAL;
pub const CLOCK_REALTIME = backend.CLOCK_REALTIME;
pub const CLOCK_MONOTONIC = backend.CLOCK_MONOTONIC;
pub const EPERM = backend.EPERM;
pub const ENOENT = backend.ENOENT;
pub const EINTR = backend.EINTR;
pub const EBADF = backend.EBADF;
pub const EAGAIN = backend.EAGAIN;
pub const EWOULDBLOCK = backend.EWOULDBLOCK;
pub const ENOMEM = backend.ENOMEM;
pub const EACCES = backend.EACCES;
pub const EFAULT = backend.EFAULT;
pub const ENODEV = backend.ENODEV;
pub const EINVAL = backend.EINVAL;
pub const ERANGE = backend.ERANGE;
pub const EDESTADDRREQ = backend.EDESTADDRREQ;
pub const EMSGSIZE = backend.EMSGSIZE;
pub const ENOPROTOOPT = backend.ENOPROTOOPT;
pub const EPROTONOSUPPORT = backend.EPROTONOSUPPORT;
pub const EOPNOTSUPP = backend.EOPNOTSUPP;
pub const EAFNOSUPPORT = backend.EAFNOSUPPORT;
pub const EADDRINUSE = backend.EADDRINUSE;
pub const EADDRNOTAVAIL = backend.EADDRNOTAVAIL;
pub const ENOBUFS = backend.ENOBUFS;
pub const EISCONN = backend.EISCONN;
pub const ENOTCONN = backend.ENOTCONN;
pub const ETIMEDOUT = backend.ETIMEDOUT;
pub const ECONNREFUSED = backend.ECONNREFUSED;
pub const EINPROGRESS = backend.EINPROGRESS;

// ---------------------------------------------------------------------------------------------------------------
// Sockets and I/O: raw C results, -1 and `errno()` on failure
pub const errno = backend.errno;
/// The text of an `errno` value (`strerror` of the C library).
pub const strerrorText = backend.strerrorText;
pub const socketFd = backend.socketFd;
pub const closeFd = backend.closeFd;
pub const bindFd = backend.bindFd;
pub const connectFd = backend.connectFd;
pub const getsocknameFd = backend.getsocknameFd;
pub const getsockoptFd = backend.getsockoptFd;
pub const setsockoptFd = backend.setsockoptFd;
pub const sendFd = backend.sendFd;
pub const sendtoFd = backend.sendtoFd;
pub const sendmsgFd = backend.sendmsgFd;
pub const recvFd = backend.recvFd;
pub const recvfromFd = backend.recvfromFd;
pub const recvmsgFd = backend.recvmsgFd;
pub const pollFds = backend.pollFds;
/// Sets or clears O_NONBLOCK with fcntl; 0 or -1.
pub const setNonblocking = backend.setNonblocking;
pub const ioctlFd = backend.ioctlFd;
pub const readFd = backend.readFd;
pub const writeFd = backend.writeFd;
pub const clockGettime = backend.clockGettime;
/// Fills a buffer with cryptographically secure random bytes.
pub const fillRandom = backend.fillRandom;

// ---------------------------------------------------------------------------------------------------------------
// Memory: ONE allocator for the whole library. It is backed by malloc/realloc/free, because the C API hands out
// memory that the caller releases with free() (the C layout path metadata, the SCMP message copies, ...).

pub const allocator: std.mem.Allocator = .{ .ptr = undefined, .vtable = &malloc_vtable };

const malloc_vtable: std.mem.Allocator.VTable = .{
    .alloc = mallocAlloc,
    .resize = mallocResize,
    .remap = mallocRemap,
    .free = mallocFree,
};

/// malloc aligns for every type of the library (at most 16 bytes); a larger alignment is a programming error.
fn mallocAlloc(_: *anyopaque, len: usize, alignment: std.mem.Alignment, _: usize) ?[*]u8 {
    if (alignment.toByteUnits() > 16) return null;
    return @ptrCast(backend.mallocRaw(len));
}

fn mallocResize(_: *anyopaque, memory: []u8, _: std.mem.Alignment, new_len: usize, _: usize) bool {
    // Shrinking in place is always fine, growing is not possible without moving
    return new_len <= memory.len;
}

fn mallocRemap(_: *anyopaque, memory: []u8, _: std.mem.Alignment, new_len: usize, _: usize) ?[*]u8 {
    return @ptrCast(backend.reallocRaw(memory.ptr, new_len));
}

fn mallocFree(_: *anyopaque, memory: []u8, _: std.mem.Alignment, _: usize) void {
    backend.freeRaw(memory.ptr);
}

/// malloc/free for memory that is given to C (use `allocator` for everything else; the two are the same heap).
pub fn cMalloc(size: usize) ?*anyopaque {
    return backend.mallocRaw(size);
}
pub fn cFree(ptr: ?*anyopaque) void {
    backend.freeRaw(ptr);
}

// ---------------------------------------------------------------------------------------------------------------
// Time

/// The wall clock (CLOCK_REALTIME).
pub fn realtime() timespec {
    var ts: timespec = undefined;
    _ = backend.clockGettime(CLOCK_REALTIME, &ts);
    return ts;
}

/// The monotonic clock (CLOCK_MONOTONIC) in nanoseconds.
pub fn monotonicNs() u64 {
    var ts: timespec = undefined;
    _ = backend.clockGettime(CLOCK_MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

pub fn monotonicMs() i64 {
    return @intCast(monotonicNs() / std.time.ns_per_ms);
}

pub fn sleepMs(ms: u32) void {
    backend.sleepNs(@as(u64, ms) * std.time.ns_per_ms);
}

/// The local calendar time of a Unix time (the fields of `struct tm` that are printed).
pub const LocalTime = struct { year: i32, month: u8, day: u8, hour: u8, minute: u8, second: u8 };

pub fn localtime(unix: i64) ?LocalTime {
    var f: [6]c_int = undefined;
    if (!backend.localtimeFields(unix, &f)) return null;
    return .{
        .second = @intCast(f[0]),
        .minute = @intCast(f[1]),
        .hour = @intCast(f[2]),
        .day = @intCast(f[3]),
        .month = @intCast(f[4] + 1),
        .year = f[5] + 1900,
    };
}

// ---------------------------------------------------------------------------------------------------------------
// Files (the VFS of the ESP-IDF has open/read/write/close as well)

/// Reads a whole file into memory allocated with `allocator`. `FileNotFound` if it cannot be opened.
pub fn readFile(path: []const u8) Error![]u8 {
    var path_buf: [512:0]u8 = undefined;
    if (path.len >= path_buf.len) return error.FileNotFound;
    @memcpy(path_buf[0..path.len], path);
    path_buf[path.len] = 0;

    const fd = backend.openRead(&path_buf);
    if (fd < 0) return error.FileNotFound;
    defer _ = backend.closeFd(fd);

    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(allocator);
    var chunk: [1024]u8 = undefined;
    while (true) {
        const n = backend.readFd(fd, &chunk, chunk.len);
        if (n < 0) {
            if (errno() == EINTR) continue;
            return error.Generic;
        }
        if (n == 0) break;
        try list.appendSlice(allocator, chunk[0..@intCast(n)]);
    }
    return list.toOwnedSlice(allocator);
}

/// A directory that is read entry by entry; `FileNotFound` if it cannot be opened.
pub const Dir = struct {
    handle: *anyopaque,

    pub fn open(path: []const u8) Error!Dir {
        var path_buf: [512:0]u8 = undefined;
        if (path.len >= path_buf.len) return error.FileNotFound;
        @memcpy(path_buf[0..path.len], path);
        path_buf[path.len] = 0;
        return .{ .handle = backend.openDir(&path_buf) orelse return error.FileNotFound };
    }

    /// The name of the next entry (also "." and ".."), null at the end. Valid until the next call.
    pub fn next(self: Dir) ?[]const u8 {
        const name = backend.readDirName(self.handle) orelse return null;
        return std.mem.span(name);
    }

    pub fn close(self: Dir) void {
        backend.closeDir(self.handle);
    }
};

/// Writes (creates or truncates) a file.
pub fn writeFile(path: []const u8, data: []const u8) Error!void {
    var path_buf: [512:0]u8 = undefined;
    if (path.len >= path_buf.len) return error.FileNotFound;
    @memcpy(path_buf[0..path.len], path);
    path_buf[path.len] = 0;

    const fd = backend.openWrite(&path_buf);
    if (fd < 0) return error.FileNotFound;
    defer _ = backend.closeFd(fd);

    var rest = data;
    while (rest.len > 0) {
        const n = backend.writeFd(fd, rest.ptr, rest.len);
        if (n < 0) {
            if (errno() == EINTR) continue;
            return error.Generic;
        }
        rest = rest[@intCast(n)..];
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Output. The library prints with the stdio of the C library, like csnet, so that its output stays in order with
// the printf output of the C programs that use it.

/// Formats into a stack buffer (longer output is cut) and prints it to the standard output.
pub fn print(comptime fmt: []const u8, args: anytype) void {
    var buf: [1024:0]u8 = undefined;
    const s = std.fmt.bufPrint(buf[0 .. buf.len - 1], fmt, args) catch buf[0 .. buf.len - 1];
    buf[s.len] = 0;
    backend.putStdout(&buf);
}

/// Like `print`, to the standard error.
pub fn eprint(comptime fmt: []const u8, args: anytype) void {
    var buf: [1024]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, fmt, args) catch &buf;
    backend.putStderr(s);
}

// ---------------------------------------------------------------------------------------------------------------
// The addresses of a host (`getaddrinfo` of the C library, of lwIP on the ESP32)

/// An address of a host.
pub const HostAddr = struct {
    storage: sockaddr_storage,
    len: socklen_t,

    pub fn family(self: *const HostAddr) c_int {
        return @as(*const sockaddr, @ptrCast(&self.storage)).family;
    }

    pub fn ptr(self: *const HostAddr) *const sockaddr {
        return @ptrCast(&self.storage);
    }
};

/// Why a lookup failed: the name has no address or cannot be looked up now (`unknown_name`), or another error of
/// `getaddrinfo` (`failed`).
pub const LookupFailure = enum { unknown_name, failed };

/// Looks up the stream socket addresses of a host and a numeric port (`getaddrinfo` with AI_NUMERICSERV, and with
/// AI_NUMERICHOST if `numeric_host`) of a family (`AF_UNSPEC` for any) and appends them to `out`, in the order of the
/// lookup. Returns null on success, or why it failed.
pub fn lookupHost(host: [*:0]const u8, port: u16, family: c_int, numeric_host: bool, out: *std.ArrayList(HostAddr)) Error!?LookupFailure {
    var port_buf: [6]u8 = undefined;
    const port_text = std.fmt.bufPrint(&port_buf, "{d}", .{port}) catch unreachable;
    port_buf[port_text.len] = 0;
    const service = port_buf[0..port_text.len :0];
    var result: ?*backend.addrinfo = null;
    const code = backend.getaddrinfoRaw(host, service, family, SOCK_STREAM, numeric_host, &result);
    if (code != 0) {
        return switch (backend.lookupStatus(code)) {
            .unknown_name => .unknown_name,
            .out_of_memory => error.OutOfMemory,
            .failed => .failed,
        };
    }
    const first = result orelse return .failed;
    defer backend.freeaddrinfoRaw(first);
    var it: ?*backend.addrinfo = first;
    while (it) |ai| : (it = ai.next) {
        const addr = ai.addr orelse continue;
        // The addresses of a stream socket fit a sockaddr_storage
        std.debug.assert(ai.addrlen <= @sizeOf(sockaddr_storage));
        var host_addr: HostAddr = .{ .storage = std.mem.zeroes(sockaddr_storage), .len = ai.addrlen };
        @memcpy(@as([*]u8, @ptrCast(&host_addr.storage))[0..ai.addrlen], @as([*]const u8, @ptrCast(addr))[0..ai.addrlen]);
        try out.append(allocator, host_addr);
    }
    return null;
}

// ---------------------------------------------------------------------------------------------------------------
// DNS and the host name (not on the ESP32: the bootstrapper is not built there)

pub const has_dns = backend.has_dns;

/// The resolver and the host name; an empty namespace on the ESP32: use it under `if (sys.has_dns)`.
pub const dns = if (has_dns) struct {
    /// `res_query` of the C library: the length of the answer, or -1.
    pub fn resQuery(dname: [*:0]const u8, class: c_int, ty: c_int, answer: []u8) c_int {
        return backend.resQuery(dname, class, ty, answer);
    }

    /// The name of the host as the C library knows it, or null.
    pub fn hostname(buf: []u8) ?[]const u8 {
        if (backend.gethostnameInto(buf) != 0) return null;
        return std.mem.sliceTo(buf, 0);
    }
} else struct {};
