//! The handshake's error sets, shared by both roles and both versions without importing a role.
const std = @import("std");
const Hello = @import("Hello.zig");
const ClientHello = @import("ClientHello.zig");
const Messages = @import("Messages.zig");
const State = @import("State.zig");
const Transcripts = @import("Transcripts.zig");
const Possession = @import("Possession.zig");
const Schedule = @import("Schedule.zig");
const Labels = @import("../crypto/Labels.zig");
const Exchange = @import("../crypto/Exchange.zig");
const Prf = @import("../crypto/Prf.zig");

pub const Error = State.AdvanceError || Hello.ParseError || Hello.EncodeError || Messages.ParseError ||
    Transcripts.CommitError || Labels.CheckError || Possession.Error || Exchange.AgreeError ||
    Schedule.InitError || Schedule.AdvanceError ||
    std.mem.Allocator.Error || error{
    Pending,
    InvalidEntropy,
    EntropyUnavailable,
    BadSignature,
    SigningFailed,
    VerificationFailed,
    VerificationRejected,
    ParametersRejected,
    UnexpectedService,
    QueueFull,
    NoSharedGroup,
    NoSharedSuite,
    NoSignatureScheme,
    /// No server credential could answer: those that must match an issuer were not named.
    NoMatchingIssuer,
    UnrecognizedName,
    /// The server's caller read the client's offer and refused it (`Server.Choice.refused`).
    ChoiceRefused,
    /// The settings chosen for a client are ones no server could be made with.
    InvalidChoice,
    /// QUIC: a ticket whose early_data gives another limit than 0xffffffff (RFC 9001 section 4.6.1).
    TicketEarlyDataLimit,
    CertificateRequired,
    UnexpectedCookie,
    InappropriateFallback,
    NoClientCertificate,
    /// A server whose only authentication is provisioned keys found none the client offered.
    PskRequired,
    BadBinder,
    /// The peer's authentication is not post-quantum where the policy requires it
    /// (`require_pq_auth`): a classical signature on its path.
    PqAuthenticationRequired,
    /// A certificate of a type the policy does not take (RFC 7250): an X.509 chain where only a
    /// pinned raw public key is, or a raw key where certificates are.
    UnsupportedCertificate,
    /// A raw public key that no pin names.
    PinMismatch,
    /// A verified leaf whose Key Usage leaves out digitalSignature: its key may not sign the
    /// handshake (RFC 8446 section 4.4.2.2), whichever verifier took the chain.
    KeyUsage,
    /// The server did not accept Encrypted Client Hello: the connection ends with ech_required.
    EchRejected,
    /// A second ClientHelloOuter's payload does not open under the first one's HPKE context.
    EchDecryptFailed,
} || ClientHello.ParseError;

pub const ExportError = Schedule.ExportError || Prf.ExportError;
