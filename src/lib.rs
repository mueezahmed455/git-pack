pub mod delta;
pub mod idx;
pub mod inflate;
pub mod pack;
pub mod sha1;

use std::fmt;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Oid(pub [u8; 20]);

impl Oid {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, PackError> {
        let arr: [u8; 20] = bytes.try_into().map_err(|_| PackError::UnexpectedEof)?;
        Ok(Self(arr))
    }

    pub fn from_hex(hex: &str) -> Result<Self, PackError> {
        let bytes = hex.as_bytes();
        if bytes.len() != 40 {
            return Err(PackError::InvalidOid(hex.to_string()));
        }
        let mut out = [0u8; 20];
        for (i, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
            let hi = hex_nibble(chunk[0]).ok_or_else(|| PackError::InvalidOid(hex.to_string()))?;
            let lo = hex_nibble(chunk[1]).ok_or_else(|| PackError::InvalidOid(hex.to_string()))?;
            out[i] = (hi << 4) | lo;
        }
        Ok(Self(out))
    }

    pub fn as_bytes(&self) -> &[u8; 20] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(40);
        for &b in &self.0 {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Oid({})", self.to_hex())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    Commit,
    Tree,
    Blob,
    Tag,
}

impl ObjectKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Commit => "commit",
            Self::Tree => "tree",
            Self::Blob => "blob",
            Self::Tag => "tag",
        }
    }
}

impl fmt::Display for ObjectKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    pub kind: ObjectKind,
    pub data: Vec<u8>,
}

#[derive(Debug)]
pub enum PackError {
    Io(std::io::Error),
    UnexpectedEof,
    InvalidMagic(&'static str),
    UnsupportedVersion(u32),
    ChecksumMismatch { expected: String, actual: String },
    Crc32Mismatch { oid: Oid, expected: u32, actual: u32 },
    InvalidZlibHeader(u16),
    CorruptDeflate(&'static str),
    Adler32Mismatch { expected: u32, actual: u32 },
    OutputLimitExceeded { limit: usize },
    InvalidDelta(&'static str),
    InvalidObjectType(u8),
    DeltaDepthExceeded(usize),
    DeltaCycle(u64),
    ObjectNotFound(Oid),
    InvalidOid(String),
    CorruptIndex(&'static str),
    CorruptPack(&'static str),
}

impl fmt::Display for PackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::UnexpectedEof => write!(f, "unexpected end of input"),
            Self::InvalidMagic(kind) => write!(f, "invalid {kind} magic header"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported version {v} (only v2 supported)"),
            Self::ChecksumMismatch { expected, actual } => {
                write!(f, "SHA-1 checksum mismatch: expected {expected}, got {actual}")
            }
            Self::Crc32Mismatch {
                oid,
                expected,
                actual,
            } => write!(
                f,
                "CRC32 mismatch for {oid}: expected {expected:#010x}, got {actual:#010x}"
            ),
            Self::InvalidZlibHeader(hdr) => write!(f, "invalid zlib header: {hdr:#06x}"),
            Self::CorruptDeflate(msg) => write!(f, "corrupt DEFLATE stream: {msg}"),
            Self::Adler32Mismatch { expected, actual } => {
                write!(
                    f,
                    "Adler-32 mismatch: expected {expected:#010x}, got {actual:#010x}"
                )
            }
            Self::OutputLimitExceeded { limit } => {
                write!(f, "decompressed output exceeds safety limit of {limit} bytes")
            }
            Self::InvalidDelta(msg) => write!(f, "invalid delta stream: {msg}"),
            Self::InvalidObjectType(t) => write!(f, "invalid pack object type: {t}"),
            Self::DeltaDepthExceeded(max) => write!(f, "delta chain depth exceeded limit ({max})"),
            Self::DeltaCycle(off) => write!(f, "delta cycle detected at offset {off}"),
            Self::ObjectNotFound(oid) => write!(f, "object not found: {oid}"),
            Self::InvalidOid(s) => write!(f, "invalid 40-char hex OID: {s}"),
            Self::CorruptIndex(msg) => write!(f, "corrupt pack index: {msg}"),
            Self::CorruptPack(msg) => write!(f, "corrupt packfile: {msg}"),
        }
    }
}

impl std::error::Error for PackError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for PackError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
