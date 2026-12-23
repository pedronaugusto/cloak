//! Counts of the work the kernels do, which tests read to hold an operation to what it claims:
//! how many exponentiations, doublings or decodings one takes. A count never holds a value, only
//! how often a step ran, which the instruction trace shows already. The observer belongs to the
//! test that installs it, and each thread has its own. Outside test builds every call compiles to
//! nothing.
const builtin = @import("builtin");

pub const Counts = struct {
    /// RSA's exponentiations by a secret exponent, at a factor's width.
    secret_walks: usize = 0,
    /// Owners made and erased for the intermediates of modular products.
    product_owners: usize = 0,
    /// Passes over an RSA modulus that double a value, as its constants are made.
    modulus_doublings: usize = 0,
    /// Division steps of the ROCA check, one for a word of the modulus.
    roca_divisions: usize = 0,
    /// Doublings of a point on a NIST curve, selected or not.
    point_doublings: usize = 0,
    /// Tables of a point's odd multiples computed for a public walk.
    odd_tables: usize = 0,
    /// Ed25519 points decoded, a field square root each.
    ed25519_decodings: usize = 0,
    /// Checks that an Ed25519 key has no small-order component, a point multiplication each.
    subgroup_checks: usize = 0,
    /// X25519 public keys worked out from their secrets, as an ECH key is checked.
    x25519_publics: usize = 0,
    /// Digests of a server's client-certificate policy, evidence and pins among it.
    ticket_policies: usize = 0,
};

threadlocal var observer: ?*Counts = null;

/// Counts this thread's work into `counts` until the next call; null ends it.
pub fn observe(counts: ?*Counts) void {
    if (builtin.is_test) observer = counts;
}

/// One more of `what`.
pub inline fn count(comptime what: @EnumLiteral()) void {
    add(what, 1);
}

/// `n` more of `what`.
pub inline fn add(comptime what: @EnumLiteral(), n: usize) void {
    if (builtin.is_test and !@inComptime()) if (observer) |counts| {
        @field(counts, @tagName(what)) += n;
    };
}
