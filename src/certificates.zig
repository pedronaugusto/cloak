//! Certificates, private keys and trust policy, independent of TLS/DTLS transports.
pub const Trust = @import("Trust.zig");
pub const PrivateKey = @import("PrivateKey.zig");
pub const Identity = @import("Identity.zig");
pub const ClientAuth = @import("ClientAuth.zig");
/// PKCS#12 (PFX) files read into a key and its certificates, and written.
pub const Pkcs12 = @import("Pkcs12.zig");
pub const verify = @import("verify.zig");
/// A CMS signature (RFC 5652) verified, its content, its signers, RFC 3161's time, and written.
pub const cms = @import("cms.zig");
/// Strict DER certificate parsing with borrowed public-key metadata.
pub const certificate = @import("certificate.zig");
/// Public-key signature verification over parsed certificate keys; no private operations.
pub const signature = @import("verify/signature.zig");
/// Public-key encryption to parsed keys (RSAES-OAEP); decryption is `PrivateKey.decrypt`'s.
pub const encryption = @import("verify/encryption.zig");
pub const types = @import("types.zig");
pub const NativeVerification = @import("NativeVerification.zig");
pub const services = @import("services.zig");
/// Certificates, certification requests and revocation lists, written: what a template says, signed.
pub const Template = @import("certificate/Template.zig").Certificate;
pub const RequestTemplate = @import("certificate/Template.zig").Request;
pub const template = @import("certificate/Template.zig");
pub const Request = @import("certificate/Request.zig");
pub const Issuer = @import("Issue.zig").Issuer;
pub const issue = @import("Issue.zig").issue;
pub const request = @import("Issue.zig").request;
/// A certificate revocation list, from a `template.Crl`.
pub const issueCrl = @import("Issue.zig").issueCrl;
pub const verifyRequest = @import("Issue.zig").verifyRequest;
/// PEM armour (RFC 7468) for any DER, read and written: certificates, requests, CRLs, keys.
/// `pem.all` reads a chain, `pem.one` the only block of a kind, `pem.Reader` every block in turn.
pub const pem = struct {
    const Blocks = @import("credentials/Blocks.zig");
    pub const write = @import("credentials/Pem.zig").write;
    pub const Kind = Blocks.Kind;
    pub const Limits = Blocks.Limits;
    pub const Block = Blocks.Block;
    pub const Reader = Blocks.Reader;
    pub const Ders = Blocks.Ders;
    pub const ReadError = Blocks.ReadError;
    pub const PickError = Blocks.PickError;
    pub const all = Blocks.all;
    pub const one = Blocks.one;
};
