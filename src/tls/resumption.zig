//! Session resumption state outside any one connection: the client's ticket cache and the
//! server's ticket keys, the sealed state a ticket carries, and the guard a server takes early data
//! by.
pub const SessionCache = @import("resumption/SessionCache.zig");
pub const TicketKeys = @import("resumption/TicketKeys.zig");
pub const Ticket = @import("resumption/Ticket.zig");
pub const ReplayGuard = @import("resumption/ReplayGuard.zig");
test {
    _ = SessionCache;
    _ = TicketKeys;
    _ = Ticket;
    _ = ReplayGuard;
}
