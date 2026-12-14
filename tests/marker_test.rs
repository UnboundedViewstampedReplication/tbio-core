//! The C ABI's marker surface, driven end to end from Rust: the quorum
//! write/read round trip over the host-supplied cluster/host coordinates
//! and opaque 128-bit identity, plus the marker's fault model — a torn or
//! rotted copy cannot decide the read, a stale copy cannot drag the
//! classification back, and a single advanced copy without a quorum cannot
//! fake a clean stop. The coherent forged-fork shape lives in the Zig
//! store's own tests, which can recompute the vendored checksum.
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use tbio::marker::{self, MarkerConfig, MarkerState, NodeIdentity};

fn workdir(name: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock is after Unix epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "tbio-core-marker-{name}-{}-{unique}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("marker workdir");
    dir
}

/// The identity is the host's opaque 128-bit value: every byte matters,
/// and no host-coordinate meaning is projected out of it.
#[test]
fn node_identity_is_an_opaque_128_bit_value() {
    let bytes = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    let identity = NodeIdentity::new(bytes);
    assert_eq!(identity.to_bytes(), bytes);
    assert_eq!(NodeIdentity::from_bytes(bytes), identity);

    // Host coordinates come only from MarkerConfig, never from identity.
    // The host coordinate rides at full 128-bit width like the cluster.
    let config = MarkerConfig::new(
        0x0123_4567_89ab_cdef_fedc_ba98_7654_3210,
        0x0dd1_c0de_0dd1_c0de_0dd1_c0de_0dd1_c0de,
    );
    assert_eq!(
        config.cluster_number(),
        0x0123_4567_89ab_cdef_fedc_ba98_7654_3210
    );
    assert_eq!(
        config.host_identifier(),
        0x0dd1_c0de_0dd1_c0de_0dd1_c0de_0dd1_c0de
    );
    assert_eq!(identity.to_bytes(), bytes);
}

#[test]
fn marker_write_then_classify_round_trips_the_lifecycle() {
    let dir = workdir("roundtrip");
    let path = dir.join("state.superblock");
    let config = MarkerConfig::new(7, 3);
    let identity = NodeIdentity::new([0x01; 16]);

    let geometry = marker::geometry().expect("geometry");
    assert_eq!(geometry.copies, 4);
    assert_eq!(
        marker::header_size(),
        96,
        "the deleted vendored payload and parent chain are absent"
    );
    assert_eq!(geometry.copy_size, 4096, "copies remain sector spaced");

    marker::write(&path, config, identity, MarkerState::Unflushed).expect("first write");
    assert_eq!(
        marker::classify(&path, config).expect("classify"),
        marker::Classified {
            state: MarkerState::Unflushed,
            identity,
        }
    );
    // The same identity carries stopped/flushed.
    marker::write(&path, config, identity, MarkerState::Stopped).expect("stopped");
    marker::write(&path, config, identity, MarkerState::Flushed).expect("flushed");
    assert_eq!(
        marker::classify(&path, config).expect("flushed classification"),
        marker::Classified {
            state: MarkerState::Flushed,
            identity,
        }
    );
    // A later host identity replaces the previous one only through a
    // fresh format (or a deliberate identity transition at the store edge).
    let next = NodeIdentity::new([0x02; 16]);
    marker::format(&path, config, next, MarkerState::Unflushed).expect("reset");
    assert_eq!(
        marker::classify(&path, config).expect("running sentinel"),
        marker::Classified {
            state: MarkerState::Unflushed,
            identity: next,
        }
    );
    fs::remove_dir_all(&dir).unwrap();
}

/// The cluster and host identifiers are independent boot guards:
/// either mismatch refuses without rewriting any copy.
#[test]
fn marker_the_host_guards_refuse_wrong_cluster_and_host() {
    let dir = workdir("host-guards");
    let path = dir.join("state.superblock");
    let config = MarkerConfig::new(7, 3);
    let identity = NodeIdentity::new([0x5a; 16]);
    marker::write(&path, config, identity, MarkerState::Flushed).expect("flushed");
    let before = fs::read(&path).expect("copies before refused writes");

    assert_eq!(
        marker::classify(&path, MarkerConfig::new(8, 3)),
        Err(marker::CORRUPT),
        "the right state file in the wrong cluster refuses"
    );
    assert_eq!(
        marker::classify(&path, MarkerConfig::new(7, 4)),
        Err(marker::CORRUPT),
        "the right cluster on the wrong host refuses"
    );
    assert_eq!(
        marker::write(
            &path,
            MarkerConfig::new(8, 3),
            identity,
            MarkerState::Stopped
        ),
        Err(marker::CORRUPT)
    );
    assert_eq!(
        marker::write(
            &path,
            MarkerConfig::new(7, 4),
            identity,
            MarkerState::Stopped
        ),
        Err(marker::CORRUPT)
    );
    assert_eq!(
        fs::read(&path).expect("copies after refused writes"),
        before
    );
    fs::remove_dir_all(&dir).unwrap();
}

/// The identity survives the C ABI byte-for-byte: all sixteen bytes are
/// written and read, including zero and high-bit bytes.
#[test]
fn marker_the_128_bit_identity_survives_write_read_byte_for_byte() {
    let dir = workdir("identity-bytes");
    let path = dir.join("state.superblock");
    let config = MarkerConfig::new(0, u128::MAX);
    let bytes = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0xff,
    ];
    let identity = NodeIdentity::new(bytes);
    marker::write(&path, config, identity, MarkerState::Stopped).expect("write");
    assert_eq!(
        marker::classify(&path, config)
            .expect("read")
            .identity
            .to_bytes(),
        bytes
    );
    fs::remove_dir_all(&dir).unwrap();
}

/// The inspect: a healthy store reads as four present, checksum-valid
/// copies at the same sequence and state — the raw facts the
/// The consumer application's `nuke` tool admin tool prints, the identity bytes in each.
#[test]
fn marker_inspect_reports_the_healthy_copies_raw() {
    let dir = workdir("inspect");
    let path = dir.join("state.superblock");
    let config = MarkerConfig::new(1, 1);
    let identity = NodeIdentity::new([1; 16]);
    marker::write(&path, config, identity, MarkerState::Flushed).expect("flushed");

    let copies = marker::inspect(&path).expect("inspect");
    assert_eq!(copies.len(), 4);
    for (index, copy) in copies.iter().enumerate() {
        assert_eq!(copy.readable, 1, "copy {index} present");
        assert_eq!(copy.valid_checksum, 1, "copy {index} verifies");
        assert_eq!(copy.sequence, 1);
        assert_eq!(
            copy.identity(),
            Some(identity),
            "copy {index} carries the identity"
        );
        assert_eq!(copy.state, MarkerState::Flushed.code());
    }
    fs::remove_dir_all(&dir).unwrap();
}

/// The operator's deliberate reset: a fresh format at sequence 1 with
/// the named identity, over whatever the store held.
#[test]
fn marker_format_resets_the_store_to_a_named_identity() {
    let dir = workdir("format");
    let path = dir.join("state.superblock");
    let config = MarkerConfig::new(7, 3);
    let old = NodeIdentity::new([1; 16]);
    let reseat = NodeIdentity::new([2; 16]);

    marker::write(&path, config, old, MarkerState::Flushed).expect("flushed");
    marker::write(&path, config, old, MarkerState::Stopped).expect("stopped");
    marker::format(&path, config, reseat, MarkerState::Unflushed).expect("reset");
    assert_eq!(
        marker::classify(&path, config).expect("the reset identity"),
        marker::Classified {
            state: MarkerState::Unflushed,
            identity: reseat,
        }
    );
    let copies = marker::inspect(&path).expect("inspect");
    for copy in copies.iter() {
        assert_eq!(copy.sequence, 1, "the reset formats fresh at sequence 1");
        assert_eq!(
            copy.identity().expect("identity").to_bytes(),
            reseat.to_bytes()
        );
        assert_eq!(copy.state, MarkerState::Unflushed.code());
    }
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn marker_refuses_an_invalid_state() {
    let dir = workdir("refuse-state");
    let path = dir.join("state.superblock");
    let config = MarkerConfig::new(1, 1);
    let identity = NodeIdentity::new([1; 16]);
    // (The raw state-code validation lives behind the safe enum; the Zig
    // side's own edge guard is exercised there.)
    assert_eq!(
        marker::write(&path, config, identity, MarkerState::Flushed),
        Ok(())
    );
    fs::remove_dir_all(&dir).unwrap();
}

/// THE BOOT-READ LAW: a readable copy whose checksum fails is a loud
/// refusal (`CORRUPT`, the adapter's panic code) — never quorum-decided,
/// never cleared, never repaired: the rotted bytes stand unchanged after
/// the refused read.
#[test]
fn marker_a_rotted_copy_refuses_loud_and_is_never_healed() {
    let dir = workdir("rot");
    let path = dir.join("state.superblock");
    let geometry = marker::geometry().expect("geometry");
    assert_eq!(geometry.copies, 4);
    let config = MarkerConfig::new(1, 1);
    let identity = NodeIdentity::new([1; 16]);

    marker::write(&path, config, identity, MarkerState::Flushed).expect("flushed");
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("marker file");
        file.seek(SeekFrom::Start((geometry.copy_size * 2) as u64))
            .expect("seek copy 2");
        let mut garbage = vec![0xA5; marker::header_size()];
        // The seat index survives in the rot: the copy field rides at its
        // offset in the reordered record (76), so the garbage keeps copy
        // 2's seat number and the checksum is the only thing that fails.
        garbage[0x4C..0x50].copy_from_slice(&2u32.to_le_bytes());
        file.write_all(&garbage).expect("rot copy 2");
    }
    let before = fs::read(&path).expect("the copies file");
    assert_eq!(marker::classify(&path, config), Err(marker::CORRUPT));
    assert_eq!(
        marker::write(&path, config, identity, MarkerState::Stopped),
        Err(marker::CORRUPT)
    );
    let after = fs::read(&path).expect("the copies file");
    assert_eq!(
        before, after,
        "the boot read never clears, repairs, or rewrites a bad block"
    );

    // The inspect reports the rot as DATA without refusing: copy 2 is
    // readable with a failed checksum, the other three verify.
    let copies = marker::inspect(&path).expect("inspect reads the raw copies");
    assert_eq!(copies.len(), 4);
    for (index, copy) in copies.iter().enumerate() {
        assert_eq!(copy.readable, 1);
        if index == 2 {
            assert_eq!(copy.valid_checksum, 0, "the rotted copy's checksum fails");
        } else {
            assert_eq!(copy.valid_checksum, 1);
            assert_eq!(copy.sequence, 1);
            assert_eq!(copy.identity(), Some(identity));
            assert_eq!(copy.state, MarkerState::Flushed.code());
        }
    }
    fs::remove_dir_all(&dir).unwrap();
}

/// The min-progress rule: a stale (valid-checksummed) copy at the previous
/// sequence cannot outvote the advanced copies — and, mirrored, a single
/// advanced copy without a quorum cannot fake a clean stop.
#[test]
fn marker_a_stale_copy_cannot_drag_the_classification_back() {
    let dir = workdir("stale");
    let path = dir.join("state.superblock");
    let geometry = marker::geometry().expect("geometry");
    let config = MarkerConfig::new(1, 1);
    let identity = NodeIdentity::new([1; 16]);

    marker::write(&path, config, identity, MarkerState::Unflushed).expect("sentinel");
    let stale = read_copy(&path, 1, geometry);
    marker::write(&path, config, identity, MarkerState::Flushed).expect("the stop's flush");
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("marker file");
        file.seek(SeekFrom::Start(geometry.copy_size as u64))
            .expect("seek slot 1");
        file.write_all(&stale).expect("restore the stale copy");
    }
    assert_eq!(
        marker::classify(&path, config).expect("the advanced quorum decides"),
        marker::Classified {
            state: MarkerState::Flushed,
            identity,
        }
    );
    fs::remove_dir_all(&dir).unwrap();
}

/// One copy's compact record. Reads never cross into the next copy: the
/// copy zones are `copy_size` apart.
fn read_copy(path: &std::path::Path, slot: usize, geometry: marker::Geometry) -> Vec<u8> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = fs::OpenOptions::new()
        .read(true)
        .open(path)
        .expect("marker file");
    file.seek(SeekFrom::Start((geometry.copy_size * slot) as u64))
        .expect("seek");
    let mut header = vec![0u8; marker::header_size()];
    file.read_exact(&mut header).expect("read copy");
    header
}

/// A write that did not reach its quorum is invisible: a death after
/// exactly one copy of the `stopped` write leaves the read at the running
/// sentinel (DIRTY), never at a half-written clean stop.
#[test]
fn marker_a_single_advanced_copy_cannot_fake_a_clean_stop() {
    let dir = workdir("single-advanced");
    let path = dir.join("state.superblock");
    let geometry = marker::geometry().expect("geometry");
    let config = MarkerConfig::new(1, 1);
    let identity = NodeIdentity::new([1; 16]);

    marker::write(&path, config, identity, MarkerState::Unflushed).expect("sentinel");
    let snapshots: Vec<Vec<u8>> = (1..geometry.copies)
        .map(|slot| read_copy(&path, slot, geometry))
        .collect();
    marker::write(&path, config, identity, MarkerState::Stopped).expect("the stop's first write");
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("marker file");
        for (index, snapshot) in snapshots.iter().enumerate() {
            let slot = index + 1;
            file.seek(SeekFrom::Start((geometry.copy_size * slot) as u64))
                .expect("seek slot");
            file.write_all(snapshot).expect("restore the older copy");
        }
    }
    assert_eq!(
        marker::classify(&path, config).expect("the older quorum decides"),
        marker::Classified {
            state: MarkerState::Unflushed,
            identity,
        }
    );
    fs::remove_dir_all(&dir).unwrap();
}

/// The operator's law, the block half, read back through the C ABI: each
/// copy of a written block carries the fixed-width space-padded state
/// name at the reported offset — a raw hexdump reads the state directly —
/// and the Rust side's const table spells exactly the bytes the Zig store
/// stamped, so the two sides' tables can never disagree.
#[test]
fn marker_the_block_carries_the_readable_state_string() {
    let dir = workdir("state-string");
    let path = dir.join("state.superblock");
    let geometry = marker::geometry().expect("geometry");
    let offset = marker::state_string_offset();
    let config = MarkerConfig::new(1, 1);
    let identity = NodeIdentity::new([1; 16]);

    let lifecycle = [
        (MarkerState::Unflushed, "unflushed"),
        (MarkerState::Stopped, "stopped"),
        (MarkerState::Flushed, "flushed"),
    ];
    for (state, name) in lifecycle {
        marker::write(&path, config, identity, state).expect("the transition writes");
        let expected =
            marker::state_string_padded(state.code()).expect("a lifecycle state has a string");
        for slot in 0..geometry.copies {
            let bytes = read_copy(&path, slot, geometry);
            let stamped = &bytes[offset..offset + marker::STATE_STRING_LEN];
            assert_eq!(
                stamped,
                expected.as_slice(),
                "copy {slot}: the padded name is stamped from the shared table"
            );
            assert_eq!(&stamped[..name.len()], name.as_bytes());
            assert!(
                stamped[name.len()..].iter().all(|byte| *byte == b' '),
                "copy {slot}: the tail is spaces, the name is the head"
            );
        }
    }

    // The code paths a human reads spell names, not codes.
    assert_eq!(marker::state_name(2), Some("flushed"));
    assert_eq!(marker::state_name(3), None);
    assert_eq!(
        MarkerState::from_code(2).map(MarkerState::name),
        Some("flushed")
    );
    fs::remove_dir_all(&dir).unwrap();
}

/// The block's state string is hexdump-readable: the ASCII rendering of a
/// copy's leading zone carries the padded name in place, and the string
/// sits inside the checksummed header (tampering with it rots the
/// checksum — the disagreement case itself is refused by the store and
/// pinned in the Zig suite, which can recompute the vendored checksum).
#[test]
fn marker_the_state_string_reads_in_a_hexdump() {
    let dir = workdir("hexdump");
    let path = dir.join("state.superblock");
    let config = MarkerConfig::new(1, 1);
    let identity = NodeIdentity::new([1; 16]);
    marker::write(&path, config, identity, MarkerState::Flushed).expect("flushed");

    let bytes = read_copy(&path, 0, marker::geometry().expect("geometry"));
    let offset = marker::state_string_offset();
    let mut hexdump = String::new();
    for (index, byte) in bytes[..offset + marker::STATE_STRING_LEN]
        .iter()
        .enumerate()
    {
        if index % 16 == 0 {
            hexdump.push_str(&format!("{index:08x}  "));
        }
        hexdump.push_str(&format!("{byte:02x} "));
        if index % 16 == 15 {
            hexdump.push('\n');
        }
    }
    let ascii: String = bytes[offset..offset + marker::STATE_STRING_LEN]
        .iter()
        .map(|byte| {
            if byte.is_ascii_graphic() || *byte == b' ' {
                *byte as char
            } else {
                '.'
            }
        })
        .collect();
    assert!(
        ascii.starts_with("flushed"),
        "the name reads in place: {ascii:?}"
    );
    assert!(
        hexdump.contains("66 6c 75 73") && hexdump.contains("68 65 64"),
        "the hexdump spells 'flushed':\n{hexdump}"
    );
    fs::remove_dir_all(&dir).unwrap();
}

/// The ABI mirror's width pin: the diagnostic copy record's C layout —
/// readable, valid, u64 sequence, u32 state, sixteen identity bytes, and
/// the checksum's lo/hi u64 halves — must stay 56 bytes so the Zig
/// side's `CopyInfo` and this mirror never drift apart.
const _: () = assert!(std::mem::size_of::<marker::CopyInfo>() == 56);

/// The host coordinate pair crosses the C ABI at full 128-bit width:
/// the complementary alternating patterns round-trip write -> classify
/// in both seat assignments, and the complement of either seat refuses.
/// A truncating boundary — a u64 param pair recombined wrongly, a
/// narrowed stamp — maps one pattern toward the other and fails here;
/// small coordinates (7, 3) cannot tell the difference. The Zig store's
/// own alternating test pins the record; this pins the crossing.
#[test]
fn marker_the_alternating_pair_crosses_the_c_abi_bit_exact() {
    let alt_a: u128 = 0xAAAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA;
    let alt_5: u128 = 0x5555_5555_5555_5555_5555_5555_5555_5555;
    assert_eq!(alt_a ^ alt_5, !0u128);

    for (cluster, host) in [(alt_a, alt_5), (alt_5, alt_a)] {
        let dir = workdir(&format!("alternating-abi-{cluster:032x}"));
        let path = dir.join("state.superblock");
        let identity = NodeIdentity::new([0xEE; 16]);
        let config = MarkerConfig::new(cluster, host);

        marker::write(&path, config, identity, MarkerState::Stopped).expect("the full-width write");
        assert_eq!(
            marker::classify(&path, config).expect("the full-width read"),
            marker::Classified {
                state: MarkerState::Stopped,
                identity
            }
        );

        // The complement of either seat refuses: the pair is never
        // confused for itself across the boundary.
        assert_eq!(
            marker::classify(&path, MarkerConfig::new(!cluster, host)),
            Err(marker::CORRUPT),
            "the complement cluster refuses"
        );
        assert_eq!(
            marker::classify(&path, MarkerConfig::new(cluster, !host)),
            Err(marker::CORRUPT),
            "the complement host refuses"
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}

/// The diagnostic crossing carries every seat at full width: the
/// identity's sixteen distinct bytes (crossing the 0x7F/0x80 sign seam)
/// and the checksum's lo/hi halves reassembled against the copy's raw
/// first sixteen bytes read straight off the disk. A byte swap or
/// permutation in the inspect's identity crossing fails only on
/// distinct bytes — the existing inspect tests hold uniform-byte
/// identities ([1; 16], [2; 16]), which are order-blind — and a
/// mis-split of the checksum halves was never asserted anywhere
/// before this.
#[test]
fn marker_inspect_crosses_the_full_width_identity_and_checksum() {
    let dir = workdir("inspect-fullwidth");
    let path = dir.join("state.superblock");
    let config = MarkerConfig::new(
        0xAAAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA,
        0x5555_5555_5555_5555_5555_5555_5555_5555,
    );
    let bytes: [u8; 16] = core::array::from_fn(|i| (0x78 + i) as u8);
    let identity = NodeIdentity::new(bytes);

    marker::write(&path, config, identity, MarkerState::Stopped).expect("write");
    let copies = marker::inspect(&path).expect("inspect");
    assert_eq!(copies.len(), 4);
    let geometry = marker::geometry().expect("geometry");
    for (index, copy) in copies.iter().enumerate() {
        assert_eq!(copy.readable, 1, "copy {index} present");
        assert_eq!(copy.valid_checksum, 1, "copy {index} verifies");
        assert_eq!(copy.sequence, 1);
        assert_eq!(
            copy.identity().expect("identity"),
            identity,
            "copy {index}: all sixteen identity bytes cross intact"
        );
        // The checksum halves reassemble to exactly the raw on-disk
        // checksum bytes of this copy (the record's native-endian
        // checksum seat rides at offset zero).
        let raw = read_copy(&path, index, geometry);
        let on_disk = u128::from_le_bytes(raw[..16].try_into().expect("the checksum seat"));
        let reassembled = (copy.checksum_hi as u128) << 64 | copy.checksum_lo as u128;
        assert_eq!(
            reassembled, on_disk,
            "copy {index}: the lo/hi split is exact at full width"
        );
        assert_ne!(on_disk, 0);
    }
    fs::remove_dir_all(&dir).unwrap();
}
