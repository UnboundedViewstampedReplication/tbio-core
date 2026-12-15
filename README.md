# tbio-core

The durable-IO strip: the **AOF** (append-only write-behind log) and the **lifecycle marker
store** over the superblock quorum-of-copies construction, vendored from
[TigerBeetle](https://github.com/tigerbeetle/tigerbeetle) release tag **0.17.9** as a stripped Zig
source tree (`zig/`), compiled with upstream's pinned Zig 0.14.1 to a C-ABI cdylib, behind a safe
Rust wrapper.

System
description, the C ABI, the optional force knob, the retention policy, and the standby learner
wiring live in [`AOF.md`](AOF.md); the WAL snapshot engine lives in [`WAL.md`](WAL.md); the
upstream file map and every strip is recorded in [`VENDORED.md`](VENDORED.md).

**What this crate is not.** It carries no VSR journal and no grid. Upstream's consensus WAL — two
contiguous circular buffers, `Zone.wal_headers` for redundant headers and `Zone.wal_prepares` for
the messages — and the async direct-IO backends that serve it are deliberately not vendored (see
the strip list in `VENDORED.md`). The AOF is upstream's write-behind log of committed prepares,
written with plain blocking page-cached IO — upstream's own comment: "This is written *without*
O_DIRECT" — and upstream's own file doc states it "borrows durability from the WAL precisely
because its writes are page-cached blocking calls". Files written here parse with upstream's
`aof debug` / `aof merge`, and the vendored iterator reads any file upstream wrote; the name
should not be read as a promise of WAL-grade semantics. What this crate *does* carry is a
different animal: the lock table's own rotating snapshot WAL (`wal_snapshot.zig`) — first-party
code, documented in [`WAL.md`](WAL.md), built on the same vendored primitives, page-cached on the
steady path, fsynced once on the shutdown generation — not the VSR journal, and never a
substitute for it.

## What the C ABI exposes

Three families (`zig/src/aof_c.zig` for the first two, `zig/src/wal_c.zig` for the third):

- **The AOF family** — `tbio_aof_open` (with the optional `force_flush` knob),
  `tbio_aof_append`, `tbio_aof_flush`, `tbio_aof_close`, and the reader
  `tbio_aof_iter_open` / `tbio_aof_iter_next` / `tbio_aof_iter_close`. Each entry is a fixed
  u128 magic plus the full Prepare message, Aegis-checksummed per entry and chained across
  entries (`parent` → previous checksum), with the chain validated on read.
- **The lifecycle-marker family** — `tbio_aof_marker_geometry`, `tbio_aof_marker_write`,
  `tbio_aof_marker_classify`, `tbio_aof_marker_inspect`, `tbio_aof_marker_format`,
  `tbio_aof_marker_state_string_offset`, and `tbio_aof_marker_header_size`. The marker store uses
  the vendored flexible-quorum construction with four sector-aligned copies of a compact
  96-byte bespoke record. Each copy is Aegis-checksummed with its `copy` field excluded and
  carries the latest-wins `sequence` (a torn, misdirected, or rotted copy is detectable rather
  than trusted). Writes verify at the `.verify` threshold (3/4); reads resolve by highest sequence
  at the `.open` threshold (2/4). The host supplies the cluster and host numbers — the
  coordinate pair at full 128-bit width — both checked on every read and write, plus an opaque
  128-bit identity preserved
  byte-for-byte. The record carries the lifecycle state and its readable state string; the
  clean-stop era/view companion remains a separate record. The checksum is validated before any
  classification logic, so a rotted copy is always corruption. The record carries no format
  version — there is no old format to refuse (uvr-core's termination chapter §4; Lampson &
  Sturgis 1979 §5.1, "the good, the complete, or the newest").
- **The WAL snapshot family** (`wal_c.zig`, over `wal_snapshot.zig`; see [`WAL.md`](WAL.md)) — `wal_open`,
  `wal_submit`, `wal_durable_submit`, `wal_pump`, `wal_event_fd`, `wal_flush_sync`,
  `wal_load`, `wal_load_durable`, `wal_status`, `wal_close`, the record exchange
  `wal_record_encode` / `wal_record_decode` / `wal_frame_encode` / `wal_frame_decode`, and
  `wal_canary_bump_copy` / `wal_canary_fat_bump_copy` (the copy canary). Pointer-only
  exchanges, caller-owned memory, errno-style refusals; the lock table's two-stream
  double-ring rotating WAL, driven by the libuv loop.

The Rust wrapper adds, above the C ABI and not exported through it: the safe `AofFile` surface
with the optional force knob, the typed envelope record layer over the raw append, and the
`{unixepoch}.aof` retention planner.

## Systems it serves

- **The uVRR contract.** The marker implements the termination chapter's lifecycle marker (the §4
  "quorum of copies" construction) from [uvr-core](https://github.com/UnboundedViewstampedReplication/uvr-core)
  ([docs/uvr-io-obligations.md](https://github.com/UnboundedViewstampedReplication/uvr-core/blob/main/docs/uvr-io-obligations.md)).
- **[UnboundedViewstampedReplication/lunet-locks](https://github.com/UnboundedViewstampedReplication/lunet-locks)**, two consumers with
  different halves:
  - `ext/advisory_lock` takes **only the marker store** (`tbio::marker`) for its
    lifecycle and identity writes: the graceful-stop path drains its own event series, then writes
    the `stopped` and `flushed` marker rounds through this store, so a marker that says flushed
    vouches for the drained bytes under it. The `LKE1` record series in that crate's `aof.rs` and
    `journal.rs` is its own code — the TigerBeetle AOF *pattern*, not this crate's AOF.
  - `examples/lease-sequencer` takes **the AOF** as its flight recorder: the envelope records of
    the node's raw uVRR wire messages are appended through the vendored AOF and replayed by the
    bridge to serve the console UI (`/locks`, `/events`, `/metrics`, `/telemetry/log`).
  - `ext/advisory_lock`'s `WalSnapshotStore` takes **the WAL snapshot store** as its
    `StateStore`: the lock table's two-stream double-ring rotating WAL, driven by the libuv
    loop with zero fsyncs on the steady path and one fsync on the shutdown generation.

## Ownership and the alpha contract

This crate is vast mostly because TigerBeetle built it: the vendored
strip, the vendored primitives (`checksum.zig`, the message pool, the
`vsr` core), and the conventions are upstream's, kept verbatim and
stripped only where the strips are recorded. What this repository adds
is a thin surface: the C ABIs (`aof_c.zig`, the WAL snapshot store's
`wal_c.zig`), the first-party WAL snapshot engine (`wal_snapshot.zig`,
the two-stream double-ring rotating WAL of the lock table, `WAL.md`),
the IO backends, and the thin safe Rust wrapper.

It is consumed by, written for, and owned by
[lunet-locks](https://github.com/UnboundedViewstampedReplication/lunet-locks); there is no
other consumer. The crate is **alpha and unreleased**: its release tags
(`YYYY.MM.DD-${sha}`, annotated, cut on `main` only) are alpha tags, and
anyone depending on this repository accepts that contract — the latest
alpha tag is the only supported state, no backwards compatibility, no
migration, and old artefacts are deleted rather than kept alive. When
the consumer application itself stabilises, this crate's contract stabilises with it;
until then, the tags name the evidence, and nothing else.

## Layout

| Path | Contents |
|---|---|
| `zig/src/` | The vendored strip (`aof.zig`, `marker.zig`, the vendored `vsr/superblock*.zig`, and the minimal dependency closure; see VENDORED.md) |
| `zig/src/aof_c.zig` | The C ABI surface over the vendored strip (crate-owned) |
| `zig/src/wal_snapshot.zig` | The two-stream double-ring rotating WAL: the lock table's snapshot engine (crate-owned) |
| `zig/src/wal_c.zig` | The WAL snapshot store's C ABI surface (crate-owned) |
| `zig/src/wal_canary.zig` | The copy canary: the cross-ABI layout/endianness proof (crate-owned) |
| `zig/src/io/wal_uring_linux.zig` | The Linux io_uring + eventfd backend of the WAL store (crate-owned) |
| `zig/build.zig` | cdylib + static library + test steps, the `vsr_options` module, the fine-grain log gate, the `check-linux` cross-compile gate |
| `src/lib.rs` | Safe wrapper: `AofFile` open/append/flush/close with the optional force knob |
| `src/marker.rs` | The lifecycle marker surface over the vendored superblock copies |
| `src/envelope.rs` | The typed telemetry record layer over the raw AOF append |
| `src/retention.rs` | The `{unixepoch}.aof` retention planner (pure, unit-tested) |
| `src/ffi.rs` | The raw FFI bindings over the cdylib |
| `tests/` | The retention, envelope, and marker suites plus the FFI append/read round-trip smoke |
| `LICENSE-TigerBeetle` | Upstream Apache-2.0 licence text, verbatim |

## Build and test

The wrapper and its suites build and test from this repository's root:

```console
cargo test
```

`build.rs` compiles the Zig cdylib with the pinned Zig 0.14.1 (`TBIO_ZIG`
→ `mise which zig` → PATH) and links the wrapper against it. The Zig side
has its own suite, run from `zig/`:

```console
zig build test        # vendored suite plus marker fault-model tests
zig build check-linux # x86_64-linux cross-compile of the WAL backend
```

Both suites use the pinned toolchains: Rust `1.96.0` from
`rust-toolchain.toml`, and Zig `0.14.1`. This repository has no `mise.toml`
— the Zig pin is upstream's (`zig/download.sh` pins 0.14.1 for the
0.17.9 release) — so run the suites under `mise exec zig@0.14.1 -- …`
(or set `TBIO_ZIG`) when no mise-activated shell provides zig. Neither
pin moves for a rename.

## Attribution and licence

The TigerBeetle name and copyright remain those of the
[TigerBeetle project](https://github.com/tigerbeetle/tigerbeetle). This
software makes no claim to be in any way related to the TigerBeetle DB
project. The naming of that origin is intended to give credit and is in no
way to be seen as an endorsement of this code, which is customised.

The vendored sources are from tigerbeetle/tigerbeetle release tag 0.17.9,
upstream licence **Apache-2.0** (`LICENSE-TigerBeetle`, verbatim). This
repository is likewise **Apache-2.0** (`LICENSE`). Apache-2.0 is
permissive: the vendored files remain Apache-2.0 with attribution and
licence notice preserved, and the combined work carries no copyleft
obligation from them. This corrects the item spec's AGPL-3.0 premise —
the pinned release is not AGPL-3.0; the full licence discussion is in
[`AOF.md`](AOF.md).

Thanks to the TigerBeetle team and contributors for the durable AOF and VSR
implementation on which this adapter is built.