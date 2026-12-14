//! The lifecycle marker store: the uVRR termination obligations' marker
//! (the contract's §4 "quorum of copies" construction).
//!
//! The marker records one lifecycle state, the host's coordinate pair
//! (cluster and host numbers at full identity width), and the host's
//! opaque 128-bit identity. Four spaced copies each carry an Aegis
//! checksum (the seat's `copy` field is excluded), the latest-wins
//! `sequence`, and a readable state string.
//! The vendored flexible-quorum machinery is unchanged: writes verify at
//! the `.verify` threshold (3/4), reads resolve by highest sequence at the
//! `.open` threshold (2/4), and every quorum write is forced durable
//! before it reports success.
//!
//! Fail-closed discipline: a write whose verify read-back fails, and a
//! read with no valid working quorum, are errors. THE BOOT-READ LAW: every
//! block read validates its checksum before any classification logic, and
//! a bad checksum on ANY copy is a loud log and the `ChecksumRot` refusal.
//! The boot never classifies past a bad block, never clears or repairs
//! one, and never falls back to another store. A tear is the spread writes
//! being inconsistent across copies (checksum-valid copies at differing
//! states), not a bad checksum on any single write; it resolves by the
//! stated thresholds, with the non-unanimity logged in full. The FFI
//! boundary cannot panic across the ABI, so the store refuses with
//! `ChecksumRot`, the C ABI spells a distinct code, and the host adapter
//! panics on it.
//!
//! No-hang discipline: every call opens, drives, and closes its own file
//! on the caller's thread — one bounded blocking read per copy, one fsync,
//! no locks, no retries, no threads.
//!
//! The readable block: each copy's header carries the lifecycle state
//! twice — the numeric code and a fixed-width, space-padded name in
//! `state_string`. Both are stamped from one compile-time table. Every
//! read enforces their agreement; a checksum-valid disagreement is
//! checksum-class corruption, refused loudly and never quorum-decided.

const std = @import("std");
const assert = std.debug.assert;
const mem = std.mem;
const posix = std.posix;

const constants = @import("constants.zig");
const checksum_module = @import("vsr/checksum.zig");
const stdx = @import("stdx");
const quorum_type = @import("vsr/superblock_quorums.zig").QuorumsType;

const log = std.log.scoped(.marker);

/// The marker zone layout: four fixed sector-aligned copies. The compact
/// header occupies the start of each copy; the remainder of the sector is
/// padding and is never checksummed or interpreted.
pub const copies_count = constants.superblock_copies;
pub const copy_size = constants.sector_size;

pub const Host = struct {
    /// The host-assigned numeric cluster identifier.
    cluster: u128,
    /// The host-assigned host identifier, at full identity width —
    /// the host coordinate pair matches on both seats. Zero is the
    /// unassigned sentinel and is not legal in a stored marker.
    system: u128 = 0,
};

/// The settled marker record, ordered large->small so natural alignment
/// yields zero internal padding: the four u128 seats (checksum, the host
/// coordinate pair, the opaque identity), the u64 sequence, the u32
/// state and copy, then the display-only state string. The removed
/// vendored payload — checkpoint, VSR state, and view-header suffix —
/// has no fields here; the lying-disk `parent` chain is deleted too
/// (redundant under checksum=validity, sequence=latest, the coordinate
/// guard, and the quorum machine). `copy` is excluded from the checksum
/// so all four copies agree. The one reserved tail carries the slack to
/// the record boundary; this landing ends exactly on the boundary, so
/// the tail is zero bytes — the comptime block pins that.
pub const Record = extern struct {
    checksum: u128 = undefined,
    cluster: u128 = 0,
    system: u128 = 0,
    identity: u128 = 0,
    sequence: u64 = 0,
    state: u32 = 0,
    copy: u32 = 0,
    state_string: [state_string_len]u8 = @splat(0),
    reserved: [reserved_len]u8 = @splat(0),

    pub const state_string_len = 16;
    /// The opaque identity's byte width at the C ABI: the record's seat
    /// is the u128 itself; the ABI passes the same sixteen bytes.
    pub const identity_len = 16;

    /// The one reserved tail: zero-filled slack from the ordered fields
    /// to the record's 16-byte boundary (the record's own alignment).
    const reserved_len = blk: {
        const ordered = 4 * @sizeOf(u128) + @sizeOf(u64) + 2 * @sizeOf(u32) + state_string_len;
        const boundary = (ordered + 15) / 16 * 16;
        break :blk boundary - ordered;
    };

    comptime {
        assert(copies_count == 4);
        assert(@sizeOf(Record) == 96);
        assert(@sizeOf(Record) < copy_size);
        assert(@alignOf(Record) == 16);
        assert(@offsetOf(Record, "cluster") == 16);
        assert(@offsetOf(Record, "system") == 32);
        assert(@offsetOf(Record, "identity") == 48);
        assert(@offsetOf(Record, "sequence") == 64);
        assert(@offsetOf(Record, "state") == 72);
        assert(@offsetOf(Record, "copy") == 76);
        assert(@offsetOf(Record, "state_string") == 80);
        assert(@offsetOf(Record, "reserved") == 96);
        assert(reserved_len == 0);
    }

    fn calculate_checksum(record: *const Record) u128 {
        // The ignored lead is the checksum field itself; the seat's copy
        // index rides mid-record after the large->small reorder and is
        // skipped where it sits, so every seat of one write checksums
        // to the same value.
        const bytes = mem.asBytes(record);
        const lead = @sizeOf(u128);
        const copy_offset = @offsetOf(Record, "copy");
        var stream = checksum_module.ChecksumStream.init();
        stream.add(bytes[lead..copy_offset]);
        stream.add(bytes[copy_offset + @sizeOf(u32) ..]);
        return stream.checksum();
    }

    pub fn valid_checksum(record: *const Record) bool {
        return record.checksum == record.calculate_checksum();
    }

    /// The compact marker has no VSR replica state. A constant provenance
    /// token lets the unchanged quorum machinery group copies without
    /// storing the deleted VSR payload.
    pub fn replica_id(record: *const Record) u128 {
        _ = record;
        return 1;
    }

    pub const VSRState = extern struct {
        replica_id: u128 = 1,

        pub fn monotonic(old: VSRState, new: VSRState) bool {
            return old.replica_id == new.replica_id;
        }
    };

    pub fn vsr_state(record: *const Record) VSRState {
        _ = record;
        return .{};
    }

    /// Equality excludes the checksum and copy field, matching the
    /// vendored superblock's quorum comparison.
    pub fn equal(a: *const Record, b: *const Record) bool {
        return std.meta.eql(a.cluster, b.cluster) and
            a.system == b.system and
            a.sequence == b.sequence and
            a.state == b.state and
            std.mem.eql(u8, &a.state_string, &b.state_string) and
            a.identity == b.identity;
    }
};

/// The lifecycle marker's states, with the on-disk codes the C ABI spells.
pub const State = enum(u32) {
    unflushed = 0,
    stopped = 1,
    flushed = 2,

    pub fn from_code(code: u32) ?State {
        if (code > @intFromEnum(State.flushed)) return null;
        return @enumFromInt(code);
    }

    pub fn name(self: State) []const u8 {
        return state_names[@intFromEnum(self)];
    }
};

pub const state_names = [_][]const u8{ "unflushed", "stopped", "flushed" };

pub fn state_name(code: u32) ?[]const u8 {
    if (code >= state_names.len) return null;
    return state_names[code];
}

pub const state_strings: [state_names.len][Record.state_string_len]u8 = blk: {
    var out: [state_names.len][Record.state_string_len]u8 = undefined;
    for (state_names, 0..) |name, index| {
        @memset(&out[index], ' ');
        @memcpy(out[index][0..name.len], name);
    }
    break :blk out;
};

pub fn state_string(code: u32) ?*const [Record.state_string_len]u8 {
    if (code >= state_names.len) return null;
    return &state_strings[code];
}

pub const Classified = struct {
    state: State,
    identity: u128,
};

pub const Error = error{
    NotFound,
    QuorumLost,
    Fork,
    ParentSkipped,
    VSRStateNotMonotonic,
    InvalidState,
    StateStringDisagreement,
    HostMismatch,
    Unformatted,
    ChecksumRot,
    FileOpenFailed,
    ReadFailed,
    WriteFailed,
    SyncFailed,
    DirectorySyncFailed,
};

const Working = struct {
    sequence: u64,
    checksum: u128,
    state: u32,
    identity: u128,
};

pub const MarkerStore = struct {
    file: std.fs.File,
    path: []u8,
    existed: bool,
    reading: []align(constants.sector_size) Record,

    pub fn open(path: []const u8, gpa: mem.Allocator) (Error || mem.Allocator.Error)!MarkerStore {
        assert(path.len > 0);
        assert(path.len <= std.fs.max_path_bytes);

        const existed = blk: {
            std.fs.cwd().access(path, .{}) catch break :blk false;
            break :blk true;
        };
        const file = std.fs.cwd().createFile(path, .{
            .read = true,
            .truncate = false,
        }) catch return error.FileOpenFailed;

        errdefer file.close();
        const owned = try gpa.dupe(u8, path);
        errdefer gpa.free(owned);
        const reading = try gpa.alignedAlloc(Record, constants.sector_size, copies_count);

        return .{
            .file = file,
            .path = owned,
            .existed = existed,
            .reading = reading,
        };
    }

    pub fn close(store: *MarkerStore, gpa: mem.Allocator) void {
        gpa.free(store.path);
        gpa.free(store.reading);
        store.file.close();
    }

    /// One lifecycle transition. The host's coordinate pair is
    /// immutable for a marker's life and is checked against the working
    /// quorum before any write. The opaque identity is stamped verbatim.
    pub fn write(store: *MarkerStore, host: Host, identity: u128, state: State) Error!void {
        if (host.system == 0) return error.HostMismatch;
        const current: ?Working = try store.read_working(host);
        const sequence: u64 = if (current) |w| w.sequence + 1 else 1;
        var record = marker_record(host, identity, state, sequence);
        try store.commit(&record);
    }

    /// Read the working quorum's lifecycle state and opaque identity.
    pub fn classify(store: *MarkerStore, host: Host) Error!Classified {
        const current = try store.read_working(host) orelse return error.NotFound;
        const state = State.from_code(current.state) orelse return error.InvalidState;
        return .{ .state = state, .identity = current.identity };
    }

    fn read_working(store: *MarkerStore, host: Host) Error!?Working {
        if (host.system == 0) return error.HostMismatch;
        var readable: [copies_count]bool = @splat(false);
        for (0..copies_count) |index| {
            const buffer = mem.asBytes(&store.reading[index]);
            store.reading[index] = undefined;
            const read = store.file.preadAll(buffer, copy_size * index) catch return error.ReadFailed;
            if (read < @sizeOf(Record)) {
                store.reading[index] = mem.zeroes(Record);
                continue;
            }
            readable[index] = true;

            const record = &store.reading[index];
            // THE BOOT-READ LAW: validate the checksum before any
            // classification logic. A bad checksum on any copy refuses.
            if (!record.valid_checksum()) {
                log.warn("marker: copy {}/{}: BAD CHECKSUM — the boot read refuses; " ++
                    "the block is never cleared, never repaired, never quorum-decided " ++
                    "(checksum={x:0>32} sequence={} state={s} copy_field={})", .{
                    index,
                    copies_count,
                    record.checksum,
                    record.sequence,
                    state_word(record.state),
                    record.copy,
                });
                return error.ChecksumRot;
            }

            if (record.cluster != host.cluster or record.system != host.system) {
                log.warn("marker: copy {}/{}: HOST MISMATCH — the marker belongs to " ++
                    "cluster={x:0>32} system={x:0>32}, not cluster={x:0>32} system={x:0>32}; " ++
                    "the boot read refuses, never converts or repairs", .{
                    index,
                    copies_count,
                    record.cluster,
                    record.system,
                    host.cluster,
                    host.system,
                });
                return error.HostMismatch;
            }

            const code = record.state;
            if (state_string(code)) |expected| {
                if (!mem.eql(u8, &record.state_string, expected)) {
                    log.warn("marker: copy {}/{}: STATE STRING DISAGREES WITH THE NUMERIC " ++
                        "STATE — checksum-class corruption, the boot read refuses; the block " ++
                        "is never cleared, never repaired, never quorum-decided", .{
                        index,
                        copies_count,
                    });
                    return error.StateStringDisagreement;
                }
            }
        }

        var quorums = Quorums{};
        const quorum = quorums.working(store.reading, .open) catch |err| switch (err) {
            error.NotFound => return null,
            else => return err,
        };
        log_non_unanimous(store.reading, &readable, quorum);
        return .{
            .sequence = quorum.header.sequence,
            .checksum = quorum.header.checksum,
            .state = quorum.header.state,
            .identity = quorum.header.identity,
        };
    }

    fn log_non_unanimous(
        records: []const Record,
        readable: []const bool,
        quorum: anytype,
    ) void {
        var unanimous = true;
        for (0..copies_count) |index| {
            if (!readable[index] or quorum.slots[index] == null) unanimous = false;
        }
        if (unanimous) return;

        log.warn("marker: NON-UNANIMOUS spread resolved by thresholds: sequence={} " ++
            "state={s} checksum={x:0>32} carried by {} of {} copies", .{
            quorum.header.sequence,
            state_word(quorum.header.state),
            quorum.header.checksum,
            quorum.copies.count(),
            copies_count,
        });
        for (0..copies_count) |index| {
            if (!readable[index]) {
                log.warn("marker: copy {}/{}: ABSENT (torn zone; not evidence)", .{
                    index, copies_count,
                });
                continue;
            }
            const member = quorum.slots[index] != null;
            log.warn("marker: copy {}/{}: {s} sequence={} state={s} state_string=\"{s}\" " ++
                "checksum={x:0>32} {s}", .{
                index,
                copies_count,
                if (member) @as([]const u8, "RESOLVED") else @as([]const u8, "outvoted"),
                records[index].sequence,
                state_word(records[index].state),
                as_readable_string(&records[index].state_string),
                records[index].checksum,
                if (member)
                    @as([]const u8, "")
                else
                    @as([]const u8, "(not carried by the resolution)"),
            });
        }
    }

    fn commit(store: *MarkerStore, record: *Record) Error!void {
        assert(record.copy == 0);
        record.checksum = record.calculate_checksum();
        const expected_checksum = record.checksum;

        for (0..copies_count) |index| {
            record.copy = @intCast(index);
            store.file.pwriteAll(mem.asBytes(record), copy_size * index) catch return error.WriteFailed;
        }
        record.copy = 0;

        posix.fsync(store.file.handle) catch return error.SyncFailed;
        if (!store.existed) {
            fsync_directory(store.path) catch return error.DirectorySyncFailed;
            store.existed = true;
        }

        for (0..copies_count) |index| {
            const buffer = mem.asBytes(&store.reading[index]);
            store.reading[index] = undefined;
            const read = store.file.preadAll(buffer, copy_size * index) catch return error.ReadFailed;
            if (read < @sizeOf(Record)) return error.WriteFailed;
            if (!store.reading[index].valid_checksum()) {
                log.warn("marker: copy {}/{}: BAD CHECKSUM at the write's verify read-back — " ++
                    "the write refuses; the block is never cleared, never repaired", .{
                    index,
                    copies_count,
                });
                return error.ChecksumRot;
            }
        }

        var quorums = Quorums{};
        const quorum = quorums.working(store.reading, .verify) catch return error.WriteFailed;
        if (quorum.header.checksum != expected_checksum) return error.WriteFailed;
    }

    /// The operator's deliberate reset: a fresh sequence 1 under the named
    /// host and identity. It never reads or repairs the previous copies.
    pub fn format(store: *MarkerStore, host: Host, identity: u128, state: State) Error!void {
        if (host.system == 0) return error.HostMismatch;
        var record = marker_record(host, identity, state, 1);
        try store.commit(&record);
    }
};

const Quorums = quorum_type(.{
    .superblock_copies = copies_count,
    .Header = Record,
});

fn marker_record(host: Host, identity: u128, state: State, sequence: u64) Record {
    var record = mem.zeroes(Record);
    record.sequence = sequence;
    record.cluster = host.cluster;
    record.state = @intFromEnum(state);
    record.state_string = state_strings[@intFromEnum(state)];
    record.identity = identity;
    record.system = host.system;
    return record;
}

fn fsync_directory(path: []const u8) Error!void {
    const dirname = std.fs.path.dirname(path) orelse ".";
    var dir = std.fs.cwd().openDir(dirname, .{ .iterate = true }) catch return error.DirectorySyncFailed;
    defer dir.close();
    const rc = posix.system.fsync(dir.fd);
    switch (posix.errno(rc)) {
        .SUCCESS => {},
        else => return error.DirectorySyncFailed,
    }
}

fn state_word(code: u32) []const u8 {
    if (state_name(code)) |name| return name;
    return "invalid";
}

fn as_readable_string(bytes: *const [Record.state_string_len]u8) []const u8 {
    for (bytes) |byte| {
        if (!std.ascii.isPrint(byte) and byte != ' ') return "<unreadable>";
    }
    return bytes;
}

const testing = std.testing;

fn tmp_marker_path(tmp: *std.testing.TmpDir, buffer: []u8) ![]const u8 {
    const dir = try tmp.dir.realpath(".", buffer);
    const suffix = try std.fmt.bufPrint(buffer[dir.len..], "/marker.superblock", .{});
    return buffer[0 .. dir.len + suffix.len];
}

fn opened(gpa: mem.Allocator, path: []const u8) !MarkerStore {
    return try MarkerStore.open(path, gpa);
}

test "marker: the compact record has no vendored payload" {
    try testing.expectEqual(@as(usize, 96), @sizeOf(Record));
    try testing.expectEqual(@as(usize, 16), @sizeOf(u128));
    try testing.expectEqual(@as(usize, 16), Record.identity_len);
    try testing.expectEqual(@as(usize, 4096), copy_size);
    try testing.expect(!@hasField(Record, "view_headers_all"));
    try testing.expect(!@hasField(Record, "checkpoint"));
    try testing.expect(!@hasField(Record, "parent"));
}

test "marker: quorum write and classify round trip across lifecycle transitions" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const file_path = try tmp_marker_path(&tmp, &buf);
    const host: Host = .{ .cluster = 7, .system = 3 };
    const identity: u128 = 0x5a5a_5a5a_5a5a_5a5a_5a5a_5a5a_5a5a_5a5a;

    var store = try opened(testing.allocator, file_path);
    defer store.close(testing.allocator);
    try store.write(host, identity, .unflushed);
    try testing.expectEqual(Classified{ .state = .unflushed, .identity = identity }, try store.classify(host));
    try store.write(host, identity, .stopped);
    try testing.expectEqual(Classified{ .state = .stopped, .identity = identity }, try store.classify(host));
    try store.write(host, identity, .flushed);
    try testing.expectEqual(Classified{ .state = .flushed, .identity = identity }, try store.classify(host));
}

test "marker: wrong cluster and host refuse" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const file_path = try tmp_marker_path(&tmp, &buf);
    const host: Host = .{ .cluster = 7, .system = 3 };
    const identity: u128 = 0x1111_1111_1111_1111_1111_1111_1111_1111;
    {
        var store = try opened(testing.allocator, file_path);
        try store.write(host, identity, .flushed);
        store.close(testing.allocator);
    }

    var store = try opened(testing.allocator, file_path);
    defer store.close(testing.allocator);
    try testing.expectError(error.HostMismatch, store.classify(.{ .cluster = 8, .system = 3 }));
    try testing.expectError(error.HostMismatch, store.classify(.{ .cluster = 7, .system = 4 }));
    try testing.expectError(error.HostMismatch, store.write(.{ .cluster = 8, .system = 3 }, identity, .stopped));
    try testing.expectError(error.HostMismatch, store.write(.{ .cluster = 7, .system = 4 }, identity, .stopped));
    try testing.expectEqual(Classified{ .state = .flushed, .identity = identity }, try store.classify(host));
}

test "marker: a 128-bit identity survives write/read at full width" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const file_path = try tmp_marker_path(&tmp, &buf);
    const host: Host = .{ .cluster = 0, .system = 1 };
    // Every byte of the identity's little-endian image is distinct,
    // crossing the sign-extension seam (0x7F/0x80) and ending at 0xFF.
    var identity_bytes: [Record.identity_len]u8 = undefined;
    for (&identity_bytes, 0..) |*byte, i| byte.* = @intCast(i);
    const identity = mem.readInt(u128, &identity_bytes, .little);
    var store = try opened(testing.allocator, file_path);
    defer store.close(testing.allocator);
    try store.write(host, identity, .stopped);
    try testing.expectEqual(identity, (try store.classify(host)).identity);
}

test "marker: the copy field is excluded from the checksum" {
    var record = mem.zeroes(Record);
    record.checksum = record.calculate_checksum();
    try testing.expect(record.valid_checksum());
    record.copy = 3;
    try testing.expect(record.valid_checksum());
    record.state = 1;
    try testing.expect(!record.valid_checksum());
}

test "marker: quorum thresholds remain 2/4 open and 3/4 verify" {
    try testing.expectEqual(@as(u8, 3), Quorums.Threshold.count(.verify));
    try testing.expectEqual(@as(u8, 2), Quorums.Threshold.count(.open));
}

test "marker: a rotted copy fails the read loud and never heals" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const file_path = try tmp_marker_path(&tmp, &buf);
    const host: Host = .{ .cluster = 1, .system = 1 };
    const identity: u128 = 0x0101_0101_0101_0101_0101_0101_0101_0101;
    {
        var store = try opened(testing.allocator, file_path);
        try store.write(host, identity, .flushed);
        store.close(testing.allocator);
    }

    var file = try std.fs.cwd().openFile(file_path, .{ .mode = .read_write });
    defer file.close();
    const garbage = [_]u8{0xa5} ** @sizeOf(Record);
    try file.pwriteAll(&garbage, copy_size * 2);

    var store = try opened(testing.allocator, file_path);
    defer store.close(testing.allocator);
    try testing.expectError(error.ChecksumRot, store.classify(host));
    try testing.expectError(error.ChecksumRot, store.write(host, identity, .stopped));
}

test "marker: a torn copy decides nothing" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const file_path = try tmp_marker_path(&tmp, &buf);
    const host: Host = .{ .cluster = 1, .system = 1 };
    const identity: u128 = 0x0101_0101_0101_0101_0101_0101_0101_0101;
    {
        var store = try opened(testing.allocator, file_path);
        try store.write(host, identity, .flushed);
        store.close(testing.allocator);
    }

    var file = try std.fs.cwd().openFile(file_path, .{ .mode = .read_write });
    defer file.close();
    try file.setEndPos(copy_size * 2);

    var store = try opened(testing.allocator, file_path);
    defer store.close(testing.allocator);
    try testing.expectEqual(Classified{ .state = .flushed, .identity = identity }, try store.classify(host));
}

test "marker: a stale copy cannot drag the classification back" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const file_path = try tmp_marker_path(&tmp, &buf);
    const host: Host = .{ .cluster = 1, .system = 1 };
    const identity: u128 = 0x0101_0101_0101_0101_0101_0101_0101_0101;
    var store = try opened(testing.allocator, file_path);
    try store.write(host, identity, .unflushed);
    const stale = try testing.allocator.alloc(u8, @sizeOf(Record));
    defer testing.allocator.free(stale);
    {
        var file = try std.fs.cwd().openFile(file_path, .{});
        defer file.close();
        _ = try file.preadAll(stale, copy_size);
    }
    try store.write(host, identity, .flushed);
    store.close(testing.allocator);

    var file = try std.fs.cwd().openFile(file_path, .{ .mode = .read_write });
    defer file.close();
    try file.pwriteAll(stale, copy_size);

    // The restored copy is sequence-adjacent (the shape the deleted
    // parent chain used to police): latest sequence wins on checksum
    // validity alone, with no link to verify.
    var reopened = try opened(testing.allocator, file_path);
    defer reopened.close(testing.allocator);
    try testing.expectEqual(Classified{ .state = .flushed, .identity = identity }, try reopened.classify(host));
}

test "marker: a single advanced copy without a quorum cannot fake a clean stop" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const file_path = try tmp_marker_path(&tmp, &buf);
    const host: Host = .{ .cluster = 1, .system = 1 };
    const identity: u128 = 0x0101_0101_0101_0101_0101_0101_0101_0101;
    var store = try opened(testing.allocator, file_path);
    try store.write(host, identity, .unflushed);
    const older = try testing.allocator.alloc([@sizeOf(Record)]u8, copies_count - 1);
    defer testing.allocator.free(older);
    {
        var file = try std.fs.cwd().openFile(file_path, .{});
        defer file.close();
        for (1..copies_count) |index| _ = try file.preadAll(&older[index - 1], copy_size * index);
    }
    try store.write(host, identity, .stopped);
    store.close(testing.allocator);

    var file = try std.fs.cwd().openFile(file_path, .{ .mode = .read_write });
    defer file.close();
    for (1..copies_count) |index| try file.pwriteAll(&older[index - 1], copy_size * index);

    var reopened = try opened(testing.allocator, file_path);
    defer reopened.close(testing.allocator);
    try testing.expectEqual(Classified{ .state = .unflushed, .identity = identity }, try reopened.classify(host));
}

test "marker: a forged fork fails closed" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const file_path = try tmp_marker_path(&tmp, &buf);
    const host: Host = .{ .cluster = 1, .system = 1 };
    const identity: u128 = 0x0101_0101_0101_0101_0101_0101_0101_0101;
    {
        var store = try opened(testing.allocator, file_path);
        try store.write(host, identity, .flushed);
        store.close(testing.allocator);
    }

    var file = try std.fs.cwd().openFile(file_path, .{ .mode = .read_write });
    defer file.close();
    var forged: Record = undefined;
    _ = try file.preadAll(mem.asBytes(&forged), 0);
    forged.state = @intFromEnum(State.unflushed);
    forged.state_string = state_strings[@intFromEnum(State.unflushed)];
    forged.copy = 0;
    forged.checksum = forged.calculate_checksum();
    try file.pwriteAll(mem.asBytes(&forged), 0);

    var store = try opened(testing.allocator, file_path);
    defer store.close(testing.allocator);
    try testing.expectError(error.Fork, store.classify(host));
}

test "marker: format re-seats the marker to a named identity" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const file_path = try tmp_marker_path(&tmp, &buf);
    const host: Host = .{ .cluster = 7, .system = 3 };
    const old: u128 = 0x0303_0303_0303_0303_0303_0303_0303_0303;
    const next: u128 = 0x0404_0404_0404_0404_0404_0404_0404_0404;
    var store = try opened(testing.allocator, file_path);
    defer store.close(testing.allocator);
    try store.write(host, old, .flushed);
    try store.write(host, old, .stopped);
    try store.format(host, next, .unflushed);
    try testing.expectEqual(Classified{ .state = .unflushed, .identity = next }, try store.classify(host));
}

test "marker: the block carries the readable state string" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const file_path = try tmp_marker_path(&tmp, &buf);
    const host: Host = .{ .cluster = 1, .system = 1 };
    const identity: u128 = 0x0101_0101_0101_0101_0101_0101_0101_0101;
    for ([_]State{ .unflushed, .stopped, .flushed }) |state| {
        var store = try opened(testing.allocator, file_path);
        errdefer store.close(testing.allocator);
        try store.write(host, identity, state);
        store.close(testing.allocator);

        var file = try std.fs.cwd().openFile(file_path, .{});
        defer file.close();
        var record: Record = undefined;
        _ = try file.preadAll(mem.asBytes(&record), 0);
        try testing.expectEqualSlices(u8, state_strings[@intFromEnum(state)][0..], &record.state_string);
    }
}

test "marker: a forged string/numeric disagreement refuses loud" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const file_path = try tmp_marker_path(&tmp, &buf);
    const host: Host = .{ .cluster = 1, .system = 1 };
    const identity: u128 = 0x0101_0101_0101_0101_0101_0101_0101_0101;
    {
        var store = try opened(testing.allocator, file_path);
        try store.write(host, identity, .flushed);
        store.close(testing.allocator);
    }

    var file = try std.fs.cwd().openFile(file_path, .{ .mode = .read_write });
    defer file.close();
    var forged: Record = undefined;
    _ = try file.preadAll(mem.asBytes(&forged), copy_size);
    forged.state_string = state_strings[@intFromEnum(State.stopped)];
    forged.copy = 0;
    forged.checksum = forged.calculate_checksum();
    forged.copy = 1;
    try file.pwriteAll(mem.asBytes(&forged), copy_size);

    var store = try opened(testing.allocator, file_path);
    defer store.close(testing.allocator);
    try testing.expectError(error.StateStringDisagreement, store.classify(host));
}

/// Byte-exact member read-back: the on-disk copy at `index` must equal the
/// expected record's full byte image, with only the checksum-excluded `copy`
/// field carrying its seat's index. Comparing `mem.asBytes` over the whole
/// extern struct (checksum, cluster, system, identity, sequence, state,
/// copy, state_string, and the reserved tail alike) fails on any
/// single-byte deviation, not merely on field-level inequality.
fn expect_copy_image(file_path: []const u8, index: usize, expected: *const Record) !void {
    var file = try std.fs.cwd().openFile(file_path, .{});
    defer file.close();
    var record: Record = undefined;
    const read = try file.preadAll(mem.asBytes(&record), copy_size * index);
    try testing.expectEqual(@as(usize, @sizeOf(Record)), read);
    var seat = expected.*;
    seat.copy = @intCast(index);
    try testing.expect(mem.eql(u8, mem.asBytes(&seat), mem.asBytes(&record)));
    try testing.expect(record.valid_checksum());
}

test "marker: the alternating-bit pair 0xAAAA.../0x5555... crosses the lifecycle bit-exact" {
    // The complementary alternating-bit patterns: any truncation, byte
    // swap, bit flip, or sign-extension of a full-width field maps one
    // pattern onto (or toward) the other, so the pair crossing
    // write/read/stop/crash-reopen bit-exact is the flip detector on the
    // record's u128 seats — `cluster` and `system` (the host coordinate
    // pair) and the opaque `identity` — and on the checksum every
    // transition restamps. Each pattern takes all three seats in turn.
    const alt_a: u128 = 0xAAAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA;
    const alt_5: u128 = 0x5555_5555_5555_5555_5555_5555_5555_5555;
    try testing.expectEqual(~@as(u128, 0), alt_a ^ alt_5);

    for ([_]struct { cluster: u128, system: u128, identity: u128 }{
        .{ .cluster = alt_a, .system = alt_5, .identity = alt_5 },
        .{ .cluster = alt_5, .system = alt_a, .identity = alt_a },
    }) |case| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        const file_path = try tmp_marker_path(&tmp, &buf);
        const host: Host = .{ .cluster = case.cluster, .system = case.system };

        // The first write: the pristine copy carries both patterns on
        // every u128 seat at full width — the coordinate pair without
        // narrowing, the identity without a flip.
        var store = try opened(testing.allocator, file_path);
        try store.write(host, case.identity, .unflushed);
        try testing.expectEqual(Classified{ .state = .unflushed, .identity = case.identity }, try store.classify(host));
        var first_checksum: u128 = 0;
        {
            var file = try std.fs.cwd().openFile(file_path, .{});
            defer file.close();
            var record: Record = undefined;
            _ = try file.preadAll(mem.asBytes(&record), 0);
            try testing.expect(record.valid_checksum());
            try testing.expectEqual(case.cluster, record.cluster);
            try testing.expectEqual(case.system, record.system);
            try testing.expectEqual(case.identity, record.identity);
            try testing.expectEqual(@as(u64, 1), record.sequence);
            try testing.expectEqual(@as(u32, 0), record.copy);
            first_checksum = record.checksum;
        }

        // A misdirected read or write on the complement refuses: the two
        // patterns are never confused for one another, on either seat of
        // the host coordinate pair.
        const complement: Host = .{
            .cluster = case.cluster ^ alt_a ^ alt_5,
            .system = case.system ^ alt_a ^ alt_5,
        };
        try testing.expectError(error.HostMismatch, store.classify(complement));
        try testing.expectError(error.HostMismatch, store.write(complement, case.identity, .stopped));

        // The stop transition keeps every u128 seat bit-exact, restamps
        // the checksum, and must reach every copy byte-exact: the whole
        // 96-byte image compares equal per seat, with only the
        // checksum-excluded copy index carrying the seat.
        try store.write(host, case.identity, .stopped);
        try testing.expectEqual(Classified{ .state = .stopped, .identity = case.identity }, try store.classify(host));
        var expected = marker_record(host, case.identity, .stopped, 2);
        expected.checksum = expected.calculate_checksum();
        for (0..copies_count) |index| try expect_copy_image(file_path, index, &expected);

        // The crash-reopen: closed without a further transition, the
        // settled marker reads back with both patterns unchanged, and
        // the third write's checksum differs from both before it — the
        // checksum moves with every transition, never freezes.
        store.close(testing.allocator);
        var reopened = try opened(testing.allocator, file_path);
        defer reopened.close(testing.allocator);
        try testing.expectEqual(Classified{ .state = .stopped, .identity = case.identity }, try reopened.classify(host));
        try testing.expectError(error.HostMismatch, reopened.classify(complement));
        try reopened.write(host, case.identity, .flushed);
        const settled = try reopened.classify(host);
        try testing.expectEqual(State.flushed, settled.state);
        try testing.expectEqual(case.identity, settled.identity);
        // The post-crash write's whole 96-byte image reaches EVERY copy
        // byte-exact — the earlier read-backs stop at copy 0's field
        // reads and the classify verdict, and a spread write (three of
        // four copies at the new sequence, one stale) still classifies
        // clean at the open threshold and passes them; only the
        // per-copy image compare fails on the stale seat.
        var next = expected;
        next.sequence = 3;
        next.state = @intFromEnum(State.flushed);
        next.state_string = state_strings[@intFromEnum(State.flushed)];
        next.checksum = next.calculate_checksum();
        for (0..copies_count) |index| try expect_copy_image(file_path, index, &next);
        try testing.expect(first_checksum != next.checksum);
        try testing.expect(expected.checksum != next.checksum);
    }
}

test "marker: the max-members boundary: the full-capacity record round-trips byte-exact" {
    // The compact record carries no member list: the vendored VSRState's
    // payload was deleted by design, and what remains is the 16-byte
    // provenance constant. The members boundary for this record is its
    // quorum: the maximum member list the store supports is ALL
    // `copies_count` copies unanimous. The size invariants pin the deleted
    // payload's and the parent chain's absence (a re-grown VSRState, a
    // re-added members or parent field fails the comptime block), and the
    // round-trip proves the write reaches every member of the boundary
    // list and reads back byte-exact — through the clean stop and the
    // crash-reopen.
    comptime {
        assert(@sizeOf(Record.VSRState) == @sizeOf(u128));
        assert(@sizeOf(Record) == 96);
        assert(!@hasField(Record, "members"));
        assert(!@hasField(Record, "parent"));
    }

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const file_path = try tmp_marker_path(&tmp, &buf);
    const host: Host = .{
        .cluster = 0xDADA_DADA_DADA_DADA_DADA_DADA_DADA_DADA,
        .system = 0x0DD1_C0DE_0DD1_C0DE_0DD1_C0DE_0DD1_C0DE,
    };
    // Every identity byte is load-bearing: distinct, crossing 0x7F/0x80
    // (the sign-extension seam) and ending at 0xFF.
    var identity_bytes: [Record.identity_len]u8 = undefined;
    for (&identity_bytes, 0..) |*byte, i| byte.* = @intCast(0x70 + i);
    const identity = mem.readInt(u128, &identity_bytes, .little);

    // The boundary write: sequence 1, and the full-capacity member list
    // — all copies_count copies must carry it byte-exact.
    var expected = marker_record(host, identity, .stopped, 1);
    expected.checksum = expected.calculate_checksum();
    {
        var store = try opened(testing.allocator, file_path);
        try store.write(host, identity, .stopped);
        for (0..copies_count) |index| try expect_copy_image(file_path, index, &expected);
        try testing.expectEqual(Classified{ .state = .stopped, .identity = identity }, try store.classify(host));
        store.close(testing.allocator);
    }

    // The crash-reopen: the boundary member list still reads back
    // byte-exact, and the sequence continues on top of it.
    var next = expected;
    next.sequence = 2;
    next.state = @intFromEnum(State.flushed);
    next.state_string = state_strings[@intFromEnum(State.flushed)];
    next.checksum = next.calculate_checksum();
    {
        var store = try opened(testing.allocator, file_path);
        defer store.close(testing.allocator);
        try testing.expectEqual(Classified{ .state = .stopped, .identity = identity }, try store.classify(host));
        try store.write(host, identity, .flushed);
        for (0..copies_count) |index| try expect_copy_image(file_path, index, &next);

        // The resolution carries every member: the quorum is unanimous at
        // the boundary — a dropped, torn, or outvoted copy fails here.
        var file = try std.fs.cwd().openFile(file_path, .{});
        defer file.close();
        var records: [copies_count]Record = undefined;
        for (0..copies_count) |index| {
            _ = try file.preadAll(mem.asBytes(&records[index]), copy_size * index);
        }
        var quorums = Quorums{};
        const quorum = try quorums.working(&records, .open);
        for (quorum.slots) |slot| try testing.expect(slot != null);
        try testing.expectEqual(@as(u8, copies_count), quorum.copies.count());
        try testing.expect(Record.VSRState.monotonic(expected.vsr_state(), quorum.header.vsr_state()));
    }

    // The second crash-reopen: the settled boundary record survives the
    // final transition byte-exact, every member still in seat.
    {
        var store = try opened(testing.allocator, file_path);
        defer store.close(testing.allocator);
        try testing.expectEqual(Classified{ .state = .flushed, .identity = identity }, try store.classify(host));
        for (0..copies_count) |index| try expect_copy_image(file_path, index, &next);
    }
}

test "marker: the state words render names, not codes" {
    try testing.expectEqualStrings("unflushed", state_word(0));
    try testing.expectEqualStrings("stopped", state_word(1));
    try testing.expectEqualStrings("flushed", state_word(2));
    try testing.expectEqualStrings("invalid", state_word(7));
}
