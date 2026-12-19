const std = @import("std");
const expect = @import("shakedown").expect;
const Messages12 = @import("Messages12.zig");

test "C4 TLS 1.2 messages round-trip and refuse lengths past their parent" {
    var buffer: [512]u8 = undefined;
    // Certificate: no context and no entry extensions.
    const built = try Messages12.buildCertificate(&buffer, &.{ "leaf", "intermediate" });
    var out: [Messages12.max_certificates][]const u8 = undefined;
    try expect.equal(@as(usize, 2), try Messages12.certificate(built, 16, 65536, &out));
    try expect.equalSlices(u8, "intermediate", out[1]);
    try expect.failure(error.CertificateLimit, Messages12.certificate(built, 1, 65536, &out));
    try expect.failure(error.InvalidLength, Messages12.certificate("\x0b\x00\x00\x06\x00\x00\x09\x00\x00\x09", 16, 65536, &out));
    // ServerKeyExchange: named curve only, exact point length, a signature.
    var params_buffer: [128]u8 = undefined;
    const key: [32]u8 = @splat(9);
    const params = try Messages12.buildParams(&params_buffer, .x25519, &key);
    var ske_buffer: [256]u8 = undefined;
    const ske = try Messages12.buildServerKeyExchange(&ske_buffer, params, 0x0403, "sig");
    const parsed = try Messages12.serverKeyExchange(ske);
    try expect.equal(.x25519, parsed.group);
    try expect.equalSlices(u8, params, parsed.params);
    try expect.equalSlices(u8, "sig", parsed.signature);
    // Explicit curves, the hybrid group and short points are refused.
    try expect.failure(error.IllegalParameter, Messages12.serverKeyExchange("\x0c\x00\x00\x08\x01\x00\x1d\x00\x04\x03\x00\x00"));
    try expect.failure(error.IllegalParameter, Messages12.serverKeyExchange("\x0c\x00\x00\x09\x03\x11\xec\x01\x00\x04\x03\x00\x01"));
    // Nor a pure ML-KEM group: TLS 1.2 has only classical ones.
    try expect.failure(error.IllegalParameter, Messages12.serverKeyExchange("\x0c\x00\x00\x09\x03\x02\x02\x01\x00\x04\x03\x00\x01"));
    try expect.failure(error.IllegalParameter, Messages12.serverKeyExchange("\x0c\x00\x00\x09\x03\x00\x1d\x01\xaa\x04\x03\x00\x01"));
    // CertificateRequest and ServerHelloDone.
    const request = try Messages12.buildCertificateRequest(&buffer, &.{ 0x0403, 0x0804 }, &.{});
    const cr = try Messages12.certificateRequest(request);
    try std.testing.expect(cr.accepts(0x0804) and !cr.accepts(0x0807));
    try expect.equal(@as(?[]const u8, null), cr.authorities);
    // Names, each with its length, as the client reads them.
    const named = try Messages12.certificateRequest(try Messages12.buildCertificateRequest(&buffer, &.{0x0403}, &.{ "\x30\x00", "\x30\x02\x31\x00" }));
    try expect.equalSlices(u8, "\x00\x02\x30\x00\x00\x04\x30\x02\x31\x00", named.authorities.?);
    try expect.failure(error.InvalidMessage, Messages12.serverHelloDone("\x0e\x00\x00\x01\x00"));
    try Messages12.serverHelloDone(try Messages12.buildServerHelloDone(&buffer));
    // ClientKeyExchange: exactly the group's length.
    const cke = try Messages12.buildClientKeyExchange(&buffer, &key);
    try expect.equalSlices(u8, &key, try Messages12.clientKeyExchange(cke, .x25519));
    try expect.failure(error.IllegalParameter, Messages12.clientKeyExchange(cke, .p256));
}

test "C10 TLS 1.2 PSK messages: the identity and hint vectors, and RFC 4279's premaster" {
    var buffer: [128]u8 = undefined;
    const cke = try Messages12.buildPskClientKeyExchange(&buffer, "device-1");
    try expect.equalSlices(u8, "\x10\x00\x00\x0a\x00\x08device-1", cke);
    try expect.equalSlices(u8, "device-1", try Messages12.pskClientKeyExchange(cke));
    // A length past its parent, and bytes after the identity, are refused.
    try expect.failure(error.InvalidLength, Messages12.pskClientKeyExchange("\x10\x00\x00\x03\x00\x05a"));
    try expect.failure(error.InvalidLength, Messages12.pskClientKeyExchange("\x10\x00\x00\x04\x00\x01ab"));
    const ske = try Messages12.buildPskServerKeyExchange(&buffer, "hint");
    try expect.equalSlices(u8, "hint", try Messages12.pskServerKeyExchange(ske));
    try expect.equalSlices(u8, "", try Messages12.pskServerKeyExchange("\x0c\x00\x00\x02\x00\x00"));
    // An ECDHE ServerKeyExchange is no hint: its curve type byte breaks the vector.
    try expect.failure(error.InvalidLength, Messages12.pskServerKeyExchange("\x0c\x00\x00\x08\x03\x00\x1d\x01\xaa\x04\x03\x00"));
    var premaster: [Messages12.max_premaster]u8 = undefined;
    try expect.equalSlices(u8, "\x00\x03\x00\x00\x00\x00\x03abc", Messages12.pskPremaster(&premaster, "abc"));
}
