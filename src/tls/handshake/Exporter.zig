//! Keying material exported from an established handshake (RFC 5705, RFC 8446 section 7.5), and the
//! end of it. Of a stream, one half may export while the other fails: exporting and erasing the
//! secret take one lock, so an export is whole or refused. The secret itself stays with its owner,
//! the key schedule or TLS 1.2's `Secrets12`.
const aegis = @import("aegis");
const ExportError = @import("Errors.zig").ExportError;

const Exporter = @This();

/// Whether the secret was erased. A section is one erasure, or one derivation, whose label and
/// context are bounded (255 and 65,535 bytes at most).
erased: aegis.Guarded(bool) = .init(false),

/// Fills `out` from the secret of `machine`, a `Client` or a `Server`: `WrongPhase` before its
/// handshake is established and once the secret is erased. From either half.
pub fn fill(self: *Exporter, machine: anytype, out: []u8, label: []const u8, context: ?[]const u8) ExportError!void {
    @setRuntimeSafety(true);
    if (!machine.established) return error.WrongPhase;
    var erased = self.erased.acquire();
    defer erased.deinit();
    if (erased.value().*) return error.WrongPhase;
    if (machine.version == .tls12) {
        const secrets = machine.tls12 orelse return error.WrongPhase;
        return secrets.exportKeyingMaterial(machine.suite12 orelse return error.WrongPhase, out, label, context);
    }
    const keys = if (machine.keys) |*keys| keys else return error.WrongPhase;
    switch (keys.*) {
        // TLS 1.3 has one form: no context is the empty one (RFC 8446 section 7.5).
        inline else => |*k| try k.schedule.exportBytes(out, label, context orelse ""),
    }
}

/// Erases the secret of `machine`, whose handshake is established: TLS 1.3's exporter secret, or
/// TLS 1.2's master secret, which nothing but the exporter uses by then. From either half, any
/// number of times.
pub fn erase(self: *Exporter, machine: anytype) void {
    @setRuntimeSafety(true);
    var erased = self.erased.acquire();
    defer erased.deinit();
    if (erased.value().*) return;
    erased.value().* = true;
    if (machine.tls12) |secrets| secrets.master.deinit();
    if (machine.keys) |*keys| switch (keys.*) {
        inline else => |*k| k.schedule.exporter.deinit(),
    };
}
