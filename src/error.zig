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

//! The errors of the library and their codes in the C API (`enum scion_error` of `include/scion/scion.h`).
//!
//! Every fallible function of the library returns `Error!T`. The member `OutOfMemory` is the code
//! `SCION_ERR_MEM_ALLOC_FAIL` and has the name of the error of `std.mem.Allocator`, so that `try list.append(...)`
//! needs no conversion.

const std = @import("std");

pub const Error = error{
    Generic,
    OutOfMemory, // SCION_ERR_MEM_ALLOC_FAIL
    NoPaths,
    BufTooSmall,
    AddrFamilyUnknown,
    MaxHdrLenExceeded,
    FileNotFound,
    TopologyInvalid,
    AddrFamilyMismatch,
    NetworkAddrFamilyMismatch,
    ProtoUnknown,
    NotConnected,
    DstMismatch,
    InvalidIsdAsStr,
    WouldBlock,
    AddrInvalid,
    AlreadyBound,
    FlagNotImplemented,
    FlagNotSupported,
    SendFail,
    RecvFail,
    AddrInUse,
    AddrNotAvailable,
    OutputQueueFull,
    SockOptInvalid,
    AddrBufTooSmall,
    PathExpired,
    NotBound,
    NetworkUnknown,
    MsgTooLarge,
    SrcAddrUnknown,
    BootstrappingFail,
    SockTypeUnknown,
    ProtoIncompatible,
    IndexOutOfRange,
    NoTimestamp,
    NotSupported,
    PermissionDenied,
    ControlMsgNotImplemented,
    ControlServiceConnectFail,
    ControlServiceRequestFail,
    ControlServiceResponseInvalid,
    ControlServiceError,
    TlsSetupFail,
    QuicHandshakeFail,
    QuicClosed,
    Timeout,
    TrcInvalid,
    // Internal errors
    NotEnoughData,
    PacketFieldInvalid,
    MetaHdrInvalid,
    PathTypeInvalid,
    ScmpCodeInvalid,
    CertInvalid,
    CertChainUnverified,
    SignatureInvalid,
};

const Entry = struct { err: Error, code: c_int, message: [:0]const u8 };

/// The table of all errors: the codes and the messages of `scion_strerror` are the ones of csnet.
const table = [_]Entry{
    .{ .err = error.Generic, .code = -1, .message = "generic error" },
    .{ .err = error.OutOfMemory, .code = -2, .message = "memory allocation failed" },
    .{ .err = error.NoPaths, .code = -3, .message = "no paths" },
    .{ .err = error.BufTooSmall, .code = -4, .message = "buffer size error" },
    .{ .err = error.AddrFamilyUnknown, .code = -5, .message = "unknown address family" },
    .{ .err = error.MaxHdrLenExceeded, .code = -6, .message = "max header length exceeded" },
    .{ .err = error.FileNotFound, .code = -7, .message = "file not found" },
    .{ .err = error.TopologyInvalid, .code = -8, .message = "invalid topology" },
    .{ .err = error.AddrFamilyMismatch, .code = -9, .message = "address family mismatch" },
    .{ .err = error.NetworkAddrFamilyMismatch, .code = -10, .message = "network address family mismatch" },
    .{ .err = error.ProtoUnknown, .code = -11, .message = "unknown protocol" },
    .{ .err = error.NotConnected, .code = -12, .message = "not connected" },
    .{ .err = error.DstMismatch, .code = -13, .message = "destination IA mismatch" },
    .{ .err = error.InvalidIsdAsStr, .code = -14, .message = "invalid ISD AS string" },
    .{ .err = error.WouldBlock, .code = -15, .message = "would block" },
    .{ .err = error.AddrInvalid, .code = -16, .message = "invalid address" },
    .{ .err = error.AlreadyBound, .code = -17, .message = "socket already bound" },
    .{ .err = error.FlagNotImplemented, .code = -18, .message = "flag not implemented" },
    .{ .err = error.FlagNotSupported, .code = -19, .message = "flag not supported" },
    .{ .err = error.SendFail, .code = -20, .message = "send error" },
    .{ .err = error.RecvFail, .code = -21, .message = "receive error" },
    .{ .err = error.AddrInUse, .code = -22, .message = "address is already in use" },
    .{ .err = error.AddrNotAvailable, .code = -23, .message = "a nonexistent interface was requested or the address is not local" },
    .{ .err = error.OutputQueueFull, .code = -24, .message = "output queue is full" },
    .{ .err = error.SockOptInvalid, .code = -25, .message = "invalid socket option" },
    .{ .err = error.AddrBufTooSmall, .code = -26, .message = "address buffer error" },
    .{ .err = error.PathExpired, .code = -27, .message = "path expired" },
    .{ .err = error.NotBound, .code = -28, .message = "socket is not bound" },
    .{ .err = error.NetworkUnknown, .code = -29, .message = "network unknown" },
    .{ .err = error.MsgTooLarge, .code = -30, .message = "message too large" },
    .{ .err = error.SrcAddrUnknown, .code = -31, .message = "source address unknown" },
    .{ .err = error.BootstrappingFail, .code = -32, .message = "bootstrapping failed" },
    .{ .err = error.SockTypeUnknown, .code = -33, .message = "unknown socket type" },
    .{ .err = error.ProtoIncompatible, .code = -34, .message = "protocol incompatible with the socket type" },
    .{ .err = error.IndexOutOfRange, .code = -35, .message = "index out of range" },
    .{ .err = error.NoTimestamp, .code = -36, .message = "no timestamp" },
    .{ .err = error.NotSupported, .code = -37, .message = "not supported" },
    .{ .err = error.PermissionDenied, .code = -38, .message = "permission denied" },
    .{ .err = error.ControlMsgNotImplemented, .code = -39, .message = "control message not implemented" },
    .{ .err = error.ControlServiceConnectFail, .code = -40, .message = "could not connect to the control service" },
    .{ .err = error.ControlServiceRequestFail, .code = -41, .message = "request to the control service failed" },
    .{ .err = error.ControlServiceResponseInvalid, .code = -42, .message = "invalid response of the control service" },
    .{ .err = error.ControlServiceError, .code = -43, .message = "control service error" },
    .{ .err = error.TlsSetupFail, .code = -44, .message = "TLS setup failed" },
    .{ .err = error.QuicHandshakeFail, .code = -45, .message = "QUIC handshake failed" },
    .{ .err = error.QuicClosed, .code = -46, .message = "QUIC connection closed" },
    .{ .err = error.Timeout, .code = -47, .message = "operation timed out" },
    .{ .err = error.TrcInvalid, .code = -48, .message = "invalid TRC" },
    .{ .err = error.NotEnoughData, .code = -201, .message = "not enough data" },
    .{ .err = error.PacketFieldInvalid, .code = -202, .message = "invalid packet field" },
    .{ .err = error.MetaHdrInvalid, .code = -204, .message = "invalid meta header" },
    .{ .err = error.PathTypeInvalid, .code = -205, .message = "invalid path type" },
    .{ .err = error.ScmpCodeInvalid, .code = -206, .message = "invalid SCMP code" },
    .{ .err = error.CertInvalid, .code = -207, .message = "invalid certificate" },
    .{ .err = error.CertChainUnverified, .code = -208, .message = "certificate chain could not be verified" },
    .{ .err = error.SignatureInvalid, .code = -209, .message = "invalid signature" },
};

/// The code of an error in the C API (negative).
pub fn code(err: Error) c_int {
    for (table) |e| if (e.err == err) return e.code;
    unreachable;
}

/// The error of a code of the C API, null for 0 and for unknown codes.
pub fn fromCode(c: c_int) ?Error {
    for (table) |e| if (e.code == c) return e.err;
    return null;
}

/// The message of an error (the one of `scion_strerror`).
pub fn message(err: Error) [:0]const u8 {
    for (table) |e| if (e.err == err) return e.message;
    unreachable;
}

/// `scion_strerror`: "unknown error" for 0 and for unknown codes.
pub fn strerror(c: c_int) [:0]const u8 {
    return if (fromCode(c)) |err| message(err) else "unknown error";
}

/// 0 for success, the code of the error otherwise: the return value of most functions of the C API.
pub fn toCode(result: Error!void) c_int {
    result catch |err| return code(err);
    return 0;
}

test "every error has a unique code and message" {
    try std.testing.expectEqual(@typeInfo(Error).error_set.error_names.?.len, table.len);
    for (table, 0..) |e, i| {
        try std.testing.expect(e.code < 0);
        try std.testing.expectEqual(e.err, fromCode(e.code).?);
        for (table[i + 1 ..]) |o| {
            try std.testing.expect(e.code != o.code);
            try std.testing.expect(!std.mem.eql(u8, e.message, o.message));
        }
    }
}

test "codes of csnet" {
    try std.testing.expectEqual(@as(c_int, -1), code(error.Generic));
    try std.testing.expectEqual(@as(c_int, -2), code(error.OutOfMemory));
    try std.testing.expectEqual(@as(c_int, -43), code(error.ControlServiceError));
    try std.testing.expectEqual(@as(c_int, -206), code(error.ScmpCodeInvalid));
    try std.testing.expectEqual(@as(?Error, null), fromCode(0));
    try std.testing.expectEqual(@as(?Error, null), fromCode(-100));
}

test "strerror" {
    try std.testing.expectEqualStrings("unknown error", strerror(-12345));
    try std.testing.expectEqualStrings("unknown error", strerror(0));
    try std.testing.expectEqualStrings("no paths", strerror(-3));
}

test "toCode" {
    try std.testing.expectEqual(@as(c_int, 0), toCode({}));
    try std.testing.expectEqual(@as(c_int, -3), toCode(error.NoPaths));
}
