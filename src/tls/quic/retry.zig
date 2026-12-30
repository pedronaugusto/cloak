//! The integrity tag of a Retry packet (RFC 9001 section 5.8): the last 16 bytes of the packet, which
//! show that who sent it saw the client's Initial packet, and that it came unchanged. Versions 1 and 2
//! (RFC 9369 section 3.3.3) each have a key for it, printed in the RFC, so it keeps out nobody who did
//! see that packet.
const std = @import("std");
const aegis = @import("aegis");
const Keyed = @import("../crypto/Keyed.zig");
const Keys = @import("Keys.zig");
const versions = @import("version.zig");
const Version = versions.Version;

const Aead = Keyed.Aes128Gcm;

/// A connection id is longer than `Keys.max_connection_id`.
pub const TagError = error{InvalidConnectionId};
/// `AuthenticationFailed`: the packet is too short to have a tag, or its tag is another's,
/// another version's among them.
pub const CheckError = TagError || error{AuthenticationFailed};

/// The tag a server ends its Retry packet with. `packet` is the packet up to there, from its first
/// byte to the end of the token, and `connection_id` the Destination Connection ID of the Initial
/// packet it answers, which the packet itself does not repeat. `version` is that packet's: a Retry
/// answers in the same one.
pub fn tag(version: Version, connection_id: []const u8, packet: []const u8) TagError![Keys.tag_length]u8 {
    @setRuntimeSafety(true);
    if (connection_id.len > Keys.max_connection_id) return error.InvalidConnectionId;
    // At most 20, checked above.
    const id_length = [1]u8{@intCast(connection_id.len)};
    const constants = versions.constants(version);
    // The key is public: nothing of it is a secret to erase.
    var kept: Aead.Key = undefined;
    Aead.expand(&kept, &constants.retry_key);
    var out: [Keys.tag_length]u8 = undefined;
    Aead.authenticate(&kept, &out, &.{ &id_length, connection_id, packet }, "", constants.retry_nonce);
    return out;
}

/// Checks a Retry packet a client received, whole, its tag included, in constant time. `connection_id`
/// is the Destination Connection ID of the client's first Initial packet, and `version` that packet's:
/// a Retry of another version fails. A packet that fails is to be dropped, as if it never came. Taking one Retry at most, and none after another packet of the
/// server's, is the caller's (RFC 9000 section 17.2.5.2).
pub fn check(version: Version, connection_id: []const u8, packet: []const u8) CheckError!void {
    @setRuntimeSafety(true);
    if (packet.len < Keys.tag_length) return error.AuthenticationFailed;
    const length = packet.len - Keys.tag_length;
    const expected = try tag(version, connection_id, packet[0..length]);
    if (!aegis.secret.equal(Keys.tag_length, &expected, packet[length..][0..Keys.tag_length]).declassify("a Retry with a bad tag is dropped")) return error.AuthenticationFailed;
}

test {
    _ = @import("retry_test.zig");
}
