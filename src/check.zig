//! The root of `zig build check`: compiles all declarations of all modules without the tests (see build.zig).

comptime {
    @import("tests.zig").referenceAll();
    _ = @import("quic/root.zig");
}
