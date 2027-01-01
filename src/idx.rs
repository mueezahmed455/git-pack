use std::fs;
use std::path::Path;

use crate::sha1::sha1;
use crate::{Oid, PackError};

const IDX_MAGIC: [u8; 4] = [0xff, b't', b'O', b'c'];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexEntry {
    pub oid: Oid,
    pub offset: u64,
    pub crc32: u32,
}

#[derive(Debug, Clone)]
pub struct PackIndex {
    fanout: [u32; 256],
    oids: Vec<Oid>,
    crcs: Vec<u32>,
    offsets: Vec<u64>,
    pack_checksum: Oid,
    idx_checksum: Oid,
}

impl PackIndex {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, PackError> {
        let data = fs::read(path)?;
        Self::parse(&data)
    }

    pub fn parse(data: &[u8]) -> Result<Self, PackError> {
        // Minimum: 8 header + 1024 fanout + 40 trailer (pack + idx checksums)
        if data.len() < 8 + 1024 + 40 {
            return Err(PackError::UnexpectedEof);
        }

        if data[0..4] != IDX_MAGIC {
            return Err(PackError::InvalidMagic("pack index"));
        }

        let version = read_u32_be(&data[4..8]);
        if version != 2 {
            return Err(PackError::UnsupportedVersion(version));
        }

        let trailer_start = data.len() - 40;
        let pack_checksum = Oid::from_slice(&data[trailer_start..trailer_start + 20])?;
        let idx_checksum = Oid::from_slice(&data[trailer_start + 20..])?;

        let actual_idx = Oid(sha1(&data[..data.len() - 20]));
        if actual_idx != idx_checksum {
            return Err(PackError::ChecksumMismatch {
                expected: idx_checksum.to_hex(),
                actual: actual_idx.to_hex(),
            });
        }

        let mut fanout = [0u32; 256];
        let mut prev = 0u32;
        for (i, slot) in fanout.iter_mut().enumerate() {
            let off = 8 + i * 4;
            let val = read_u32_be(&data[off..off + 4]);
            if val < prev {
                return Err(PackError::CorruptIndex("non-monotonic fanout table"));
            }
            *slot = val;
            prev = val;
        }

        let count = fanout[255] as usize;
        let oids_start: usize = 8 + 1024;
        let oids_bytes = count
            .checked_mul(20)
            .ok_or(PackError::CorruptIndex("object count overflow"))?;
        let crcs_start = oids_start
            .checked_add(oids_bytes)
            .ok_or(PackError::CorruptIndex("offset overflow"))?;
        let crcs_bytes = count
            .checked_mul(4)
            .ok_or(PackError::CorruptIndex("crc table overflow"))?;
        let offsets_start = crcs_start
            .checked_add(crcs_bytes)
            .ok_or(PackError::CorruptIndex("offset overflow"))?;
        let offsets_bytes = count
            .checked_mul(4)
            .ok_or(PackError::CorruptIndex("offset table overflow"))?;
        let large_start = offsets_start
            .checked_add(offsets_bytes)
            .ok_or(PackError::CorruptIndex("offset overflow"))?;

        if large_start > trailer_start {
            return Err(PackError::UnexpectedEof);
        }

        let large_bytes = trailer_start - large_start;
        if !large_bytes.is_multiple_of(8) {
            return Err(PackError::CorruptIndex("misaligned 64-bit offset table"));
        }
        let large_count = large_bytes / 8;

        let mut oids = Vec::with_capacity(count);
        for i in 0..count {
            let off = oids_start + i * 20;
            let oid = Oid::from_slice(&data[off..off + 20])?;
            if let Some(last) = oids.last()
                && oid <= *last
            {
                return Err(PackError::CorruptIndex("unsorted or duplicate OID table"));
            }
            oids.push(oid);
        }

        // Verify fanout bucket boundaries match actual first bytes of OIDs
        for (bucket, &end_u32) in fanout.iter().enumerate() {
            let start = if bucket == 0 {
                0
            } else {
                fanout[bucket - 1] as usize
            };
            let end = end_u32 as usize;
            if start < end && (oids[start].0[0] as usize != bucket || oids[end - 1].0[0] as usize != bucket) {
                return Err(PackError::CorruptIndex("fanout does not match OID prefixes"));
            }
        }

        let mut crcs = Vec::with_capacity(count);
        for i in 0..count {
            let off = crcs_start + i * 4;
            crcs.push(read_u32_be(&data[off..off + 4]));
        }

        let mut offsets = Vec::with_capacity(count);
        for i in 0..count {
            let off = offsets_start + i * 4;
            let raw = read_u32_be(&data[off..off + 4]);
            let resolved = if raw & 0x8000_0000 != 0 {
                let idx64 = (raw & 0x7fff_ffff) as usize;
                if idx64 >= large_count {
                    return Err(PackError::CorruptIndex("64-bit offset index out of bounds"));
                }
                let loff = large_start + idx64 * 8;
                read_u64_be(&data[loff..loff + 8])
            } else {
                raw as u64
            };
            offsets.push(resolved);
        }

        Ok(Self {
            fanout,
            oids,
            crcs,
            offsets,
            pack_checksum,
            idx_checksum,
        })
    }

    pub fn len(&self) -> usize {
        self.oids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.oids.is_empty()
    }

    pub fn pack_checksum(&self) -> Oid {
        self.pack_checksum
    }

    pub fn idx_checksum(&self) -> Oid {
        self.idx_checksum
    }

    pub fn lookup(&self, oid: &Oid) -> Option<IndexEntry> {
        let bucket = oid.0[0] as usize;
        let lo = if bucket == 0 {
            0
        } else {
            self.fanout[bucket - 1] as usize
        };
        let hi = self.fanout[bucket] as usize;
        let rel = self.oids[lo..hi].binary_search(oid).ok()?;
        let idx = lo + rel;
        Some(IndexEntry {
            oid: self.oids[idx],
            offset: self.offsets[idx],
            crc32: self.crcs[idx],
        })
    }

    pub fn entries(&self) -> impl Iterator<Item = IndexEntry> + '_ {
        (0..self.oids.len()).map(|i| IndexEntry {
            oid: self.oids[i],
            offset: self.offsets[i],
            crc32: self.crcs[i],
        })
    }
}

fn read_u32_be(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn read_u64_be(b: &[u8]) -> u64 {
    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

pub(crate) fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc = (crc >> 8) ^ CRC32_TABLE[((crc ^ (b as u32)) & 0xff) as usize];
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_idx(entries: &[(Oid, u32, u64)], pack_checksum: Oid) -> Vec<u8> {
        let mut sorted = entries.to_vec();
        sorted.sort_by_key(|e| e.0);

        let mut buf = Vec::new();
        buf.extend_from_slice(&IDX_MAGIC);
        buf.extend_from_slice(&2u32.to_be_bytes());

        let mut fanout = [0u32; 256];
        for &(oid, _, _) in &sorted {
            for slot in &mut fanout[oid.0[0] as usize..] {
                *slot += 1;
            }
        }
        for v in fanout {
            buf.extend_from_slice(&v.to_be_bytes());
        }
        for &(oid, _, _) in &sorted {
            buf.extend_from_slice(oid.as_bytes());
        }
        for &(_, c, _) in &sorted {
            buf.extend_from_slice(&c.to_be_bytes());
        }

        let mut large = Vec::new();
        for &(_, _, off) in &sorted {
            if off >= 0x8000_0000 {
                let idx = large.len() as u32;
                large.push(off);
                buf.extend_from_slice(&(0x8000_0000 | idx).to_be_bytes());
            } else {
                buf.extend_from_slice(&(off as u32).to_be_bytes());
            }
        }
        for off in large {
            buf.extend_from_slice(&off.to_be_bytes());
        }

        buf.extend_from_slice(pack_checksum.as_bytes());
        let idx_hash = sha1(&buf);
        buf.extend_from_slice(&idx_hash);
        buf
    }

    #[test]
    fn parse_and_lookup_with_64bit_offsets() {
        let oid1 = Oid(sha1(b"one"));
        let oid2 = Oid(sha1(b"two"));
        let oid3 = Oid(sha1(b"three"));
        let missing = Oid(sha1(b"missing"));
        let pack_cs = Oid(sha1(b"pack"));

        let raw = build_idx(
            &[
                (oid1, 0x1111_2222, 12),
                (oid2, 0x3333_4444, 0x0000_0001_0000_0040),
                (oid3, 0x5555_6666, 4096),
            ],
            pack_cs,
        );

        let idx = PackIndex::parse(&raw).unwrap();
        assert_eq!(idx.len(), 3);
        assert_eq!(idx.pack_checksum(), pack_cs);
        assert_eq!(idx.lookup(&oid1).unwrap().offset, 12);
        assert_eq!(idx.lookup(&oid2).unwrap().offset, 0x0000_0001_0000_0040);
        assert_eq!(idx.lookup(&oid3).unwrap().crc32, 0x5555_6666);
        assert!(idx.lookup(&missing).is_none());
    }

    #[test]
    fn rejects_corrupt_idx() {
        let pack_cs = Oid(sha1(b"pack"));
        let mut raw = build_idx(&[(Oid(sha1(b"a")), 1, 12)], pack_cs);
        // Corrupt checksum
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        assert!(matches!(
            PackIndex::parse(&raw),
            Err(PackError::ChecksumMismatch { .. })
        ));
        // Wrong magic
        raw[0] = 0x00;
        assert!(matches!(
            PackIndex::parse(&raw),
            Err(PackError::InvalidMagic(_))
        ));
        // Truncated
        assert!(matches!(
            PackIndex::parse(&raw[..10]),
            Err(PackError::UnexpectedEof)
        ));
    }

    #[test]
    fn crc32_standard_check() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }
}
