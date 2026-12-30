//! The integrity tag of a Retry packet (RFC 9001 section 5.8): the last 16 bytes of the packet, which
//! show that who sent it saw the client's Initial packet, and that it came unchanged. The key is
//! printed in the RFC, so it keeps out nobody who did see that packet.
const std = @import("std");
const aegis = @import("aegis");
const Keyed = @import("../crypto/Keyed.zig");
const Keys = @import("Keys.zig");

const Aead = Keyed.Aes128Gcm;

/// A connection id is longer than QUIC version 1 has.
pub const TagError = error{InvalidConnectionId};
/// `AuthenticationFailed`: the packet is too short to have a tag, or its tag is another's.
pub const CheckError = TagError || error{AuthenticationFailed};

// What the secret RFC 9001 section 5.8 gives makes under "quic key" and "quic iv".
const key = [16]u8{ 0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e };
const nonce = [12]u8{ 0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb };

/// The tag a server ends its Retry packet with. `packet` is the packet up to there, from its first
/// byte to the end of the token, and `connection_id` the Destination Connection ID of the Initial
/// packet it answers, which the packet itself does not repeat.
pub fn tag(connection_id: []const u8, packet: []const u8) TagError![Keys.tag_length]u8 {
    @setRuntimeSafety(true);
    if (connection_id.len > Keys.max_connection_id) return error.InvalidConnectionId;
    // At most 20, checked above.
    const id_length = [1]u8{@intCast(connection_id.len)};
    // The key is public: nothing of it is a secret to erase.
    var kept: Aead.Key = undefined;
    Aead.expand(&kept, &key);
    var out: [Keys.tag_length]u8 = undefined;
    Aead.authenticate(&kept, &out, &.{ &id_length, connection_id, packet }, "", nonce);
    return out;
}

/// Checks a Retry packet a client received, whole, its tag included, in constant time. `connection_id`
/// is the Destination Connection ID of the client's first Initial packet. A packet that fails is to be
/// dropped, as if it never came. Taking one Retry at most, and none after another packet of the
/// server's, is the caller's (RFC 9000 section 17.2.5.2).
pub fn check(connection_id: []const u8, packet: []const u8) CheckError!void {
    @setRuntimeSafety(true);
    if (packet.len < Keys.tag_length) return error.AuthenticationFailed;
    const length = packet.len - Keys.tag_length;
    const expected = try tag(connection_id, packet[0..length]);
    if (!aegis.secret.equal(Keys.tag_length, &expected, packet[length..][0..Keys.tag_length]).declassify("a Retry with a bad tag is dropped")) return error.AuthenticationFailed;
}

test {
    _ = @import("retry_test.zig");
}
