//! The lifecycle marker surface over four spaced, Aegis-checksummed copies.
//!
//! The compact record stores a host-supplied cluster number and system
//! identifier, an opaque 128-bit identity, the lifecycle state and its
//! readable string, and the hash-chained sequence/parent pair. Writes
//! verify at the 3/4 quorum threshold with forced I/O; reads resolve at
//! the 2/4 threshold by highest sequence. THE BOOT-READ LAW: a bad checksum
//! on any copy refuses with [`CORRUPT`] and the adapter panics; the store
//! never clears, repairs, or falls back. Old format versions refuse with
//! [`INCOMPATIBLE`] and are never converted.

use std::io;
use std::num::NonZeroU16;

/// The FFI code for a readable copy that fails its checksum: the
/// boot-read law's distinct refusal code.
pub const CORRUPT: i32 = crate::ffi::CORRUPT;

/// The FFI code for an old-format marker: invalid, never converted.
pub const INCOMPATIBLE: i32 = crate::ffi::INCOMPATIBLE;

/// The host-assigned marker coordinates. The cluster number is a numeric
/// environment identifier; the system identifier names the deployment.
/// Both are supplied by the host, written on format, and checked on every
/// read and write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MarkerConfig {
    cluster: u128,
    system: NonZeroU16,
}

impl MarkerConfig {
    pub fn new(cluster: u128, system: u16) -> Self {
        Self {
            cluster,
            system: NonZeroU16::new(system).expect("system identifier must be nonzero"),
        }
    }

    pub const fn cluster_number(&self) -> u128 {
        self.cluster
    }

    pub const fn system_identifier(&self) -> u16 {
        self.system.get()
    }
}

/// The marker's opaque 128-bit identity. Every byte is significant; the
/// bytes cross the C ABI verbatim and are never packed, interpreted, or
/// projected into host coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeIdentity([u8; 16]);

impl NodeIdentity {
    pub const fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub const fn to_bytes(self) -> [u8; 16] {
        self.0
    }

    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

/// The marker zone geometry reported by the Zig side.
#[derive(Debug, Clone, Copy)]
pub struct Geometry {
    pub copies: usize,
    pub copy_size: usize,
}

/// The lifecycle marker states and their on-disk codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkerState {
    Unflushed = 0,
    Stopped = 1,
    Flushed = 2,
}

impl MarkerState {
    pub fn from_code(code: u32) -> Option<MarkerState> {
        match code {
            0 => Some(MarkerState::Unflushed),
            1 => Some(MarkerState::Stopped),
            2 => Some(MarkerState::Flushed),
            _ => None,
        }
    }

    pub const fn code(self) -> u32 {
        self as u32
    }

    pub const fn name(self) -> &'static str {
        match self {
            MarkerState::Unflushed => "unflushed",
            MarkerState::Stopped => "stopped",
            MarkerState::Flushed => "flushed",
        }
    }
}

pub const STATE_NAMES: [&str; 3] = ["unflushed", "stopped", "flushed"];

pub const fn state_name(code: u32) -> Option<&'static str> {
    match code {
        0 => Some(STATE_NAMES[0]),
        1 => Some(STATE_NAMES[1]),
        2 => Some(STATE_NAMES[2]),
        _ => None,
    }
}

pub const STATE_STRING_LEN: usize = 16;

pub const fn state_string_padded(code: u32) -> Option<[u8; STATE_STRING_LEN]> {
    let Some(name) = state_name(code) else {
        return None;
    };
    let name_bytes = name.as_bytes();
    let mut out = [b' '; STATE_STRING_LEN];
    let mut index = 0;
    while index < name_bytes.len() {
        out[index] = name_bytes[index];
        index += 1;
    }
    Some(out)
}

/// A boot classification: the working quorum's lifecycle state and opaque
/// 128-bit identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Classified {
    pub state: MarkerState,
    pub identity: NodeIdentity,
}

unsafe extern "C" {
    fn tbio_aof_marker_geometry(out_copies: *mut usize, out_copy_size: *mut usize) -> i32;
    fn tbio_aof_marker_header_size() -> usize;
    fn tbio_aof_marker_state_string_offset() -> usize;
    fn tbio_aof_marker_write(
        path_data: *const u8,
        path_len: usize,
        cluster: u128,
        system: u16,
        identity: *const u8,
        state: u32,
    ) -> i32;
    fn tbio_aof_marker_classify(
        path_data: *const u8,
        path_len: usize,
        cluster: u128,
        system: u16,
        out_identity: *mut u8,
        out_state: *mut u32,
    ) -> i32;
    fn tbio_aof_marker_inspect(
        path_data: *const u8,
        path_len: usize,
        out: *mut crate::ffi::CopyInfoRaw,
    ) -> i32;
    fn tbio_aof_marker_format(
        path_data: *const u8,
        path_len: usize,
        cluster: u128,
        system: u16,
        identity: *const u8,
        state: u32,
    ) -> i32;
}

pub fn geometry() -> io::Result<Geometry> {
    let mut copies = 0;
    let mut copy_size = 0;
    let rc = unsafe { tbio_aof_marker_geometry(&mut copies, &mut copy_size) };
    if rc != crate::ffi::OK {
        return Err(io::Error::other(format!("marker geometry FFI code {rc}")));
    }
    Ok(Geometry { copies, copy_size })
}

/// The compact header's byte size, without the per-copy sector padding.
pub fn header_size() -> usize {
    unsafe { tbio_aof_marker_header_size() }
}

pub fn state_string_offset() -> usize {
    unsafe { tbio_aof_marker_state_string_offset() }
}

/// One lifecycle transition. The host coordinates must match the existing
/// marker; a mismatch refuses with [`CORRUPT`] without rewriting copies.
/// Every byte of `identity` is stored verbatim.
pub fn write(
    path: &std::path::Path,
    config: MarkerConfig,
    identity: NodeIdentity,
    state: MarkerState,
) -> Result<(), i32> {
    let bytes = path.as_os_str().as_encoded_bytes();
    let identity = identity.to_bytes();
    let rc = unsafe {
        tbio_aof_marker_write(
            bytes.as_ptr(),
            bytes.len(),
            config.cluster_number(),
            config.system_identifier(),
            identity.as_ptr(),
            state.code(),
        )
    };
    if rc == crate::ffi::OK {
        Ok(())
    } else {
        Err(rc)
    }
}

/// The boot classification. Wrong host coordinates refuse with
/// [`CORRUPT`]; an old format refuses with [`INCOMPATIBLE`]; a bad copy
/// refuses with [`CORRUPT`]. The returned identity is byte-for-byte the
/// value stored in the working quorum.
pub fn classify(path: &std::path::Path, config: MarkerConfig) -> Result<Classified, i32> {
    let bytes = path.as_os_str().as_encoded_bytes();
    let mut identity = [0u8; 16];
    let mut state = 0;
    let rc = unsafe {
        tbio_aof_marker_classify(
            bytes.as_ptr(),
            bytes.len(),
            config.cluster_number(),
            config.system_identifier(),
            identity.as_mut_ptr(),
            &mut state,
        )
    };
    if rc != crate::ffi::OK {
        return Err(rc);
    }
    let state = MarkerState::from_code(state).ok_or(crate::ffi::SERVICE)?;
    Ok(Classified {
        state,
        identity: NodeIdentity::from_bytes(identity),
    })
}

/// One copy's raw diagnostic facts. Pure diagnostics: inspect never
/// mutates the marker file.
pub type CopyInfo = crate::ffi::CopyInfoRaw;

impl CopyInfo {
    pub fn identity(&self) -> Option<NodeIdentity> {
        Some(NodeIdentity::from_bytes(self.identity))
    }
}

pub fn inspect(path: &std::path::Path) -> io::Result<Vec<CopyInfo>> {
    let geometry = geometry()?;
    let mut out = vec![
        CopyInfo {
            readable: 0,
            valid_checksum: 0,
            sequence: 0,
            state: 0,
            identity: [0; 16],
            checksum_lo: 0,
            checksum_hi: 0,
        };
        geometry.copies
    ];
    let bytes = path.as_os_str().as_encoded_bytes();
    let rc = unsafe { tbio_aof_marker_inspect(bytes.as_ptr(), bytes.len(), out.as_mut_ptr()) };
    if rc != crate::ffi::OK {
        return Err(io::Error::other(format!(
            "marker inspect FFI code {rc} (0 = absent zones; a missing file reports SERVICE)"
        )));
    }
    Ok(out)
}

/// The operator's deliberate reset: format fresh at sequence 1 with the
/// named host coordinates, identity, and state. No read path formats over
/// existing evidence.
pub fn format(
    path: &std::path::Path,
    config: MarkerConfig,
    identity: NodeIdentity,
    state: MarkerState,
) -> Result<(), i32> {
    let bytes = path.as_os_str().as_encoded_bytes();
    let identity = identity.to_bytes();
    let rc = unsafe {
        tbio_aof_marker_format(
            bytes.as_ptr(),
            bytes.len(),
            config.cluster_number(),
            config.system_identifier(),
            identity.as_ptr(),
            state.code(),
        )
    };
    if rc == crate::ffi::OK {
        Ok(())
    } else {
        Err(rc)
    }
}
