//! QUIC packets of 1,200 bytes sealed, opened and masked under kept keys, one at a time and in runs
//! of sixteen, beside a TLS record of the same payload, whose key is expanded and whose stack is
//! erased for each. A unit is one packet in every row, a run's too, and every opening row starts with
//! the same copy of the sealed bytes. Fixed public keys are for measurement only.
const std = @import("std");
const shakedown = @import("shakedown");
const harness = @import("harness");
const Keys = harness.cloak.tls.quic.Keys;
const Epoch = harness.Epoch;
const Suite13 = harness.Suite13;

const WorkError = Epoch.InitError || Epoch.SealError || Epoch.OpenError || Keys.OpenError;

const run_length = 16;
/// A short header with an 8-byte connection id and a 4-byte packet number.
const header_length = 13;
const packet_length = 1200;
const payload_length = packet_length - header_length - Keys.tag_length;
/// A TLS record's header, content type and tag.
const record_length = 5 + payload_length + 1 + 16;

fn Context(comptime suite: Suite13) type {
    return struct {
        const Self = @This();
        const Row = shakedown.bench.Row(Self, WorkError);

        keys: Keys = undefined,
        header: [header_length]u8 = @splat(0x41),
        packets: [run_length][payload_length + Keys.tag_length]u8 = @splat(@splat(0x5a)),
        /// The packets as sealed under the numbers 0 to 15, which every opening row restores.
        sealed: [run_length][payload_length + Keys.tag_length]u8 = undefined,
        number: u62 = run_length,
        masks: [run_length][Keys.mask_length]u8 = undefined,

        tx: Epoch.Epoch(suite) = undefined,
        rx: Epoch.Epoch(suite) = undefined,
        input: [payload_length]u8 = @splat(0x5a),
        wire: [record_length]u8 = undefined,
        sealed_record: [record_length]u8 = undefined,

        fn setup(self: *Self) WorkError!void {
            const secret: [harness.suites.Hash(suite).digest_length]u8 = @splat(1);
            self.keys.init(.v1, suite, &secret);
            errdefer self.keys.deinit();
            self.sealUnder(0, run_length);
            self.sealed = self.packets;
            self.number = run_length;
            try self.tx.init(&@splat(1), &@splat(2), .{});
            errdefer self.tx.deinit();
            try self.rx.init(&@splat(1), &@splat(2), .{});
            errdefer self.rx.deinit();
            _ = try self.tx.seal(.application, &self.input, 0, &self.sealed_record);
        }

        fn teardown(self: *Self) WorkError!void {
            self.keys.deinit();
            self.tx.deinit();
            self.rx.deinit();
        }

        fn sealUnder(self: *Self, first: u62, count: usize) void {
            var run: [run_length]Keys.Sealing = undefined;
            for (run[0..count], self.packets[0..count], 0..) |*sealing, *packet, i| {
                // Below 16.
                sealing.* = .{ .number = first + @as(u62, @intCast(i)), .header = &self.header, .payload = packet[0..payload_length], .tag = packet[payload_length..] };
            }
            self.keys.sealRun(run[0..count]);
        }

        fn recordSeal(self: *Self, units: u64) WorkError!void {
            for (0..@intCast(units)) |_| {
                self.tx.sequence = .fromRaw(0);
                self.tx.bytes = .fromRaw(0);
                _ = try self.tx.seal(.application, &self.input, 0, &self.wire);
            }
            std.mem.doNotOptimizeAway(&self.wire);
        }

        fn recordOpen(self: *Self, units: u64) WorkError!void {
            for (0..@intCast(units)) |_| {
                self.wire = self.sealed_record;
                self.rx.sequence = .fromRaw(0);
                self.rx.bytes = .fromRaw(0);
                _ = try self.rx.open(&self.wire, self.wire[5..]);
            }
            std.mem.doNotOptimizeAway(&self.wire);
        }

        fn packetSeal(self: *Self, units: u64) WorkError!void {
            for (0..@intCast(units)) |_| {
                const packet = &self.packets[0];
                self.keys.seal(.{ .number = self.number, .header = &self.header, .payload = packet[0..payload_length], .tag = packet[payload_length..] });
                self.number += 1;
            }
            std.mem.doNotOptimizeAway(&self.packets);
        }

        fn packetOpen(self: *Self, units: u64) WorkError!void {
            for (0..@intCast(units)) |_| {
                self.packets[0] = self.sealed[0];
                _ = try self.keys.open(.{ .number = 0, .header = &self.header, .sealed = &self.packets[0] });
            }
            std.mem.doNotOptimizeAway(&self.packets);
        }

        fn runSeal(self: *Self, units: u64) WorkError!void {
            var left = units;
            while (left > 0) {
                const count: usize = @intCast(@min(left, run_length));
                self.sealUnder(self.number, count);
                self.number += run_length;
                left -= count;
            }
            std.mem.doNotOptimizeAway(&self.packets);
        }

        fn runOpen(self: *Self, units: u64) WorkError!void {
            var left = units;
            while (left > 0) {
                const count: usize = @intCast(@min(left, run_length));
                @memcpy(self.packets[0..count], self.sealed[0..count]);
                var run: [run_length]Keys.Opening = undefined;
                for (run[0..count], self.packets[0..count], 0..) |*opening, *packet, i| {
                    // Below 16.
                    opening.* = .{ .number = @intCast(i), .header = &self.header, .sealed = packet };
                }
                var plain: [run_length]?[]u8 = @splat(null);
                self.keys.openRun(run[0..count], plain[0..count]);
                for (plain[0..count]) |opened| if (opened == null) return error.AuthenticationFailed;
                left -= count;
            }
            std.mem.doNotOptimizeAway(&self.packets);
        }

        fn packetMask(self: *Self, units: u64) WorkError!void {
            for (0..@intCast(units)) |_| self.masks[0] = self.keys.mask(self.sealed[0][0..Keys.sample_length]);
            std.mem.doNotOptimizeAway(&self.masks);
        }

        fn runMask(self: *Self, units: u64) WorkError!void {
            var samples: [run_length]*const [Keys.sample_length]u8 = undefined;
            for (&samples, &self.sealed) |*sample, *packet| sample.* = packet[0..Keys.sample_length];
            var left = units;
            while (left > 0) {
                const count: usize = @intCast(@min(left, run_length));
                self.keys.maskRun(samples[0..count], self.masks[0..count]);
                left -= count;
            }
            std.mem.doNotOptimizeAway(&self.masks);
        }

        fn row(comptime name: []const u8, unit: []const u8, initial: u64, work: *const fn (*Self, u64) WorkError!void) Row {
            return .{ .name = @tagName(suite) ++ "/1200 " ++ name, .unit = unit, .initial = initial, .smoke = initial, .run = work, .fixture = .{ .lifetime = .row, .setup = setup, .teardown = teardown } };
        }
    };
}

fn measure(comptime suite: Suite13, init: std.process.Init, writer: *std.Io.Writer, commit: []const u8, smoke: bool) !void {
    const Work = Context(suite);
    var context: Work = .{};
    try shakedown.bench.run(WorkError, init.gpa, init.io, writer, &context, &.{
        Work.row("TLS record seal", "record", 1, Work.recordSeal),
        Work.row("packet seal", "packet", 1, Work.packetSeal),
        Work.row("packet seal, run of 16", "packet", run_length, Work.runSeal),
        Work.row("TLS record open", "record", 1, Work.recordOpen),
        Work.row("packet open", "packet", 1, Work.packetOpen),
        Work.row("packet open, run of 16", "packet", run_length, Work.runOpen),
        Work.row("header mask", "packet", 1, Work.packetMask),
        Work.row("header mask, run of 16", "packet", run_length, Work.runMask),
    }, .{ .commit = commit }, .{ .smoke = smoke, .samples = 31 });
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const smoke = args.len == 2 and std.mem.eql(u8, args[1], "--smoke");
    const commit = if (args.len == 3 and std.mem.eql(u8, args[1], "--commit")) args[2] else "unrecorded";
    var buffer: [4096]u8 = undefined;
    var out = std.Io.File.stdout().writerStreaming(init.io, &buffer);
    inline for (comptime std.enums.values(Suite13)) |suite| try measure(suite, init, &out.interface, commit, smoke);
    try out.interface.flush();
}
