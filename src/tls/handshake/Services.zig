//! The service requests of a client handshake and their answers. One gateway per
//! connection issues tokens, so a stale or repeated answer cannot reach a newer request.
const std = @import("std");
const aegis = @import("aegis");
const certificates = @import("../../certificates.zig");
const types = certificates.types;
const Client = @import("Client.zig");
const Machine = @import("Machine.zig");
const Server = @import("Server.zig");
const Alert = @import("../wire/Alert.zig").Alert;

pub const SignRequest = Client.SignRequest;

/// What the handshake asks of its caller. What a request lends (an offer, a chain and its evidence,
/// content to sign) stays until the request is answered or the handshake fails, whichever is first:
/// work that may outlive the handshake takes a copy.
pub const Service = union(enum) {
    /// Exactly this many fresh CSPRNG bytes.
    entropy: usize,
    /// Real (calendar) time.
    time,
    /// A server made with `choose`: say what this client is answered with, by what it offers. Asked
    /// once, before anything is negotiated; the offer is lent until the answer.
    choose: Server.Offer,
    /// Verify this chain and answer with the receipt or the failure: `Trust.Snapshot.judge` takes the
    /// request as it is, and `VerifyFailure.of` names a refusal.
    verify: types.Request,
    /// Sign this CertificateVerify content for the client certificate.
    sign: SignRequest,
};

pub const Request = struct { token: types.Token, service: Service };

/// Why the caller's verifier refused a chain, and the alert that says it (RFC 8446 section 6.2):
/// `untrusted` unknown_ca, `bad_certificate` bad_certificate (corrupt, or a signature that does
/// not verify), `expired` certificate_expired, `revoked` certificate_revoked, `bad_status`
/// bad_certificate_status_response (revocation evidence missing, stale or unacceptable: a staple
/// above all, RFC 6066 section 8), `unsupported` unsupported_certificate, `unknown`
/// certificate_unknown (any other reason the verifier gives: its own policy said no), `internal`
/// internal_error.
pub const VerifyFailure = enum {
    untrusted,
    bad_certificate,
    expired,
    revoked,
    bad_status,
    unsupported,
    unknown,
    internal,

    /// What a verifier may refuse a chain with: the errors of cloak's own (`Trust.Snapshot.verify` and
    /// `judge`), `Failed` for a reason of the caller's that no other error names, and what kept it from
    /// a verdict.
    pub const Error = certificates.Trust.Snapshot.JudgeError || error{ OutOfMemory, Failed } || std.Io.Cancelable;

    /// The failure that tells the peer of `err`. A verifier short of memory, canceled or given a
    /// request of another trust reached no verdict: `internal`, for a caller that ends the handshake
    /// over it; the request is still open for one that would rather ask again.
    pub fn of(err: Error) VerifyFailure {
        return switch (err) {
            error.NoTrustedPath => .untrusted,
            error.InvalidValidity => .expired,
            error.Revoked => .revoked,
            error.MissingRevocation, error.InvalidRevocation, error.StaleRevocation, error.UnknownRevocation, error.UnsupportedRevocation => .bad_status,
            // A verifier's own refusal names no defect of the certificate.
            error.Failed => .unknown,
            error.OutOfMemory, error.Canceled, error.WrongVerificationRequest => .internal,
            else => .bad_certificate,
        };
    }
};

pub const Answer = union(enum) {
    entropy: []const u8,
    entropy_failed,
    time: std.Io.Timestamp,
    chosen: Server.Choice,
    verified: *const types.Verification,
    verification_failed: VerifyFailure,
    signature: []const u8,
    signing_failed,
};

pub const AnswerError = Client.Error || error{ StaleToken, NoRequest };

const Services = @This();

generation: types.ConnectionGeneration,
issued: u64 = 0,
open: ?types.Token = null,
rejection: VerifyFailure = .internal,
refusal: Server.Choice.Refusal = .internal_error,

pub fn init(generation: types.ConnectionGeneration) Services {
    return .{ .generation = generation };
}

/// The service the handshake is waiting for, if any. Parameters and early data wait on the QUIC owner.
pub fn request(self: *Services, client: Machine) ?Request {
    @setRuntimeSafety(true);
    const need = client.need();
    if (need == .none or need == .parameters or need == .early_data) return null;
    if (self.open == null) {
        aegis.assert.invariant(self.issued != std.math.maxInt(u64), "a connection's request numbers never repeat");
        self.issued += 1;
        self.open = .{ .generation = self.generation, .id = .fromRaw(self.issued) };
    }
    const token = self.open.?;
    return .{
        .token = token,
        .service = switch (need) {
            .entropy => |e| .{ .entropy = e.len },
            .time => .time,
            .choose => .{ .choose = client.clientOffer() },
            .verify => .{ .verify = client.verification(token) },
            .sign => .{ .sign = client.signRequest() },
            .none, .parameters, .early_data => unreachable, // filtered above
        },
    };
}

/// Delivers an answer to the request `token` names. A rejected scalar draw
/// (`InvalidEntropy`) is public and leaves the request open for a fresh one; every other
/// error is the caller's to treat as terminal.
pub fn answer(self: *Services, client: Machine, token: types.Token, response: Answer) AnswerError!void {
    @setRuntimeSafety(true);
    const open = self.open orelse return error.NoRequest;
    if (!token.eql(open)) return error.StaleToken;
    switch (response) {
        .entropy => |bytes| try client.provideEntropy(bytes),
        .time => |now| try client.provideTime(now),
        .chosen => |choice| {
            if (choice == .refused) self.refusal = choice.refused;
            try client.provideChoice(choice);
        },
        .verified => |receipt| try client.provideVerification(token, receipt),
        .signature => |signature| try client.provideSignature(signature),
        .entropy_failed => return error.EntropyUnavailable,
        .signing_failed => return error.SigningFailed,
        .verification_failed => |why| {
            client.rejectVerification();
            self.rejection = why;
            return error.VerificationRejected;
        },
    }
    self.open = null;
}

/// The alert that reports `err`, with the verifier's own verdict for a rejected chain and
/// the caller's for a refused client.
pub fn alertFor(self: *const Services, err: anyerror) Alert {
    return switch (err) {
        error.VerificationRejected => switch (self.rejection) {
            .untrusted => .unknown_ca,
            .bad_certificate => .bad_certificate,
            .expired => .certificate_expired,
            .revoked => .certificate_revoked,
            .bad_status => .bad_certificate_status_response,
            .unsupported => .unsupported_certificate,
            .unknown => .certificate_unknown,
            .internal => .internal_error,
        },
        error.ChoiceRefused => switch (self.refusal) {
            .unrecognized_name => .unrecognized_name,
            .handshake_failure => .handshake_failure,
            .no_application_protocol => .no_application_protocol,
            .access_denied => .access_denied,
            .internal_error => .internal_error,
        },
        else => Client.alertFor(err),
    };
}

test "a verifier's error is told to the peer as the reason it names, and one that is no verdict as this end's" {
    const expect = @import("shakedown").expect;
    for ([_]struct { VerifyFailure.Error, VerifyFailure }{
        .{ error.NoTrustedPath, .untrusted },
        .{ error.InvalidValidity, .expired },
        .{ error.Revoked, .revoked },
        .{ error.MissingRevocation, .bad_status },
        .{ error.InvalidRevocation, .bad_status },
        .{ error.StaleRevocation, .bad_status },
        .{ error.UnknownRevocation, .bad_status },
        .{ error.UnsupportedRevocation, .bad_status },
        .{ error.Failed, .unknown },
        .{ error.IdentityMismatch, .bad_certificate },
        .{ error.InvalidSignature, .bad_certificate },
        .{ error.MissingTransparency, .bad_certificate },
        .{ error.OutOfMemory, .internal },
        .{ error.Canceled, .internal },
        .{ error.WrongVerificationRequest, .internal },
    }) |case| try expect.equal(case[1], VerifyFailure.of(case[0]));
}
