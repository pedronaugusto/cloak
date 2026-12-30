//! TLS 1.3 for QUIC: the record-free handshake, with handshake messages and traffic secrets per
//! encryption level and never records, and the keys that protect packets. Packets themselves, their
//! numbers, key phases and limits of use, CRYPTO offsets and retransmission belong to the QUIC
//! implementation that drives them.
pub const Handshake = @import("quic/Handshake.zig");
pub const Level = Handshake.Level;
/// The version of QUIC that packets are of: `Keys` and `retry` take it.
pub const Version = @import("quic/version.zig").Version;
/// The keys of one direction at one level: a packet sealed, opened, its header masked, the keys of
/// the next key phase, and Initial packets' keys.
pub const Keys = @import("quic/Keys.zig");
/// What a server takes early data by (`Handshake.EarlyData`): one for all its handshakes.
pub const ReplayGuard = @import("resumption/ReplayGuard.zig");
/// A Retry packet's integrity tag, made and checked.
pub const retry = @import("quic/retry.zig");
test {
    _ = Handshake;
    _ = Keys;
    _ = ReplayGuard;
    _ = retry;
}
