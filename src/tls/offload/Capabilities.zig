//! What the running kernel's record layer takes.
const std = @import("std");
const Keys = @import("Keys.zig");

const Capabilities = @This();

/// Per version (TLS 1.2, TLS 1.3) and direction (read, write): the ciphers it installs.
ciphers: [2][2]std.EnumSet(Keys.Cipher) = @splat(@splat(.empty)),
/// Per direction: whether it takes a TLS 1.3 key update.
rekey: [2]bool = .{ false, false },

pub fn supports(self: Capabilities, version: Keys.Version, cipher: Keys.Cipher, direction: Keys.Direction) bool {
    return self.ciphers[@intFromBool(version == .tls13)][@backingInt(direction)].contains(cipher);
}

pub fn rekeys(self: Capabilities, direction: Keys.Direction) bool {
    return self.rekey[@backingInt(direction)];
}
