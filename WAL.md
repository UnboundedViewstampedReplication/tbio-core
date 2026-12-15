# WAL.md — the lock table's snapshot WAL

The WAL snapshot engine is first-party code written for this crate: a
fixed-width, small-footprint, double write-ahead log for ephemeral,
short-lived data — locks. It follows TigerBeetle's approach to
write-ahead logging; it is not their WAL (their consensus WAL is not
vendored — see `VENDORED.md`). This document states what the engine is
and the discipline it runs under; the module docs (`wal_snapshot.zig`,
`wal_c.zig`) carry the binding detail.

## What the engine is

One fixed-size, pre-laid-out `.wal` file — 8 MiB — carrying two streams:
the **ephemeral stream** of 64-byte records and the **durable stream** of
768-byte fat frames. Each stream is a double WAL: two alternating pairs
(the copy collection), every ring a fixed distance from its neighbours so
no two rings share an erase block. The data is fixed-width and fits in
memory, so the engine carries far fewer mechanisms than a variable-length
WAL needs: no variable-length framing, no partial-entry repair — a torn
or disagreeing frame is refused, never interpreted — and expiry is the
retention policy: locks are leases, and a lease that has expired is not
data.

Every record has a header twin (the torn-write and misdirected-write
detector), the ephemeral data ring holds the bitwise NOT of its record as
the redundant second copy, and the checksums ride the vendored Aegis
primitive (`vsr.checksum`) — a copy that disagrees is corruption, never a
majority vote over nonsense.

## Rotation and expiry

A generation that exceeds a ring's capacity triggers rotation: writes
flip to the other pair, and the copy collection compacts the live set
into it — expired locks are expunged in the same pass, and the vacated
pair's header tail is zeroed so a stale record cannot resurrect. Rotation
never truncates: the compacted set is the whole record of what the
stream carries.

## The flush discipline — off the critical path

Steady-state writes are page-cached and never fsynced: the leases expire
on their own clocks, and durability is not on the lock path. The
guaranteed flush is the **shutdown generation**, in order:

1. quiesce the network — the host runtime's stopping signal; no new
   operations are accepted;
2. flush the WAL — both streams' live sets land, and exactly one fsync
   covers both (the streams share one file descriptor);
3. flush the superblock — the lifecycle marker's clean-stop rounds
   (the marker family of the C ABI, `zig/src/marker.zig`);
4. report stopped.

Async overflow is the other mode, not a failure of the above: a steady
generation that exceeds capacity is a counted refusal — the serving state
is unaffected — and on the shutdown path it is a failed stop reported to
the caller. Never a silent partial write, never a truncation.

## Startup

The boot gate read classifies the superblock state first (the marker's
checksum-before-classification law). The WAL is then recovered at open:
corrupt frames are refused, and the recovered live set decides the rejoin
version — what the node rejoins with. The distinction that matters is
dirty versus clean: a clean stop (the marker says flushed and the
shutdown generation landed) reopens with the full recovered set; a dirty
close drops in-flight state without an fsync — the documented loss
window — and a dirty boot never reads the artefact as clean.

## The two lock families

- **Numbered, nameless ephemeral locks** — the ephemeral stream's
  64-byte records: a lock id, a holder, a lease window. Short-lived by
  design.
- **Long-lived named locks** — the durable stream's 768-byte fat frames:
  the lock's variable-length names, tags and labels ride a fixed-width
  frame alongside the renewal counters, with a 32-byte SHA-256 content
  hash over the whole frame for consistency.

## The C ABI

`wal_c.zig` exports the engine over an errno-style, pointer-only ABI:
`wal_open`, `wal_submit`, `wal_durable_submit`, `wal_pump`,
`wal_event_fd`, `wal_flush_sync`, `wal_load`, `wal_load_durable`,
`wal_status`, `wal_close`, the record and frame exchanges
(`wal_record_encode` / `wal_record_decode` / `wal_frame_encode` /
`wal_frame_decode`), and the copy canary (`wal_canary_bump_copy` /
`wal_canary_fat_bump_copy`). All memory is caller-owned; nothing is
allocated or freed across a call. The host is a sans-IO single-threaded
event loop: every call runs on the thread that opened the handle.

## Purpose — the honest framing

The engine serves the paper's demonstration application: lunet-locks, a
runnable advisory-lock service that an application embeds through its C
ABI to replicate its own metadata (the paper's demonstration chapter,
`sec:demo`). It is a realistic, embeddable, small-metadata lock service —
not an externalised consistency server — and no fitness beyond that
demonstrated purpose is claimed. The design follows from the purpose:
small metadata, expiring by lease, fits a fixed-width, in-memory,
double-rotating WAL.
