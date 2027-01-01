use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use crate::delta::apply_delta;
use crate::idx::{PackIndex, crc32};
use crate::inflate::{DEFAULT_MAX_OUTPUT, decompress_zlib};
use crate::sha1::{git_object_hash, sha1};
use crate::{Object, ObjectKind, Oid, PackError};

const PACK_MAGIC: &[u8; 4] = b"PACK";
pub const MAX_DELTA_DEPTH: usize = 512;
const CACHE_BYTE_BUDGET: usize = 128 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub pack_checksum: Oid,
    pub object_count: u32,
    pub commits: u32,
    pub trees: u32,
    pub blobs: u32,
    pub tags: u32,
    pub ofs_deltas: u32,
    pub ref_deltas: u32,
    pub max_delta_depth: usize,
    pub pack_bytes: usize,
    pub unpacked_bytes: u64,
    pub idx_verified: bool,
}

#[derive(Debug, Clone, Copy)]
enum EntryKind {
    Base(ObjectKind),
    OfsDelta(u64),
    RefDelta(Oid),
}

struct RawEntry {
    kind: EntryKind,
    payload: Vec<u8>,
    next_offset: usize,
}

struct ObjectCache {
    entries: HashMap<u64, (Rc<Object>, usize)>,
    bytes: usize,
    budget: usize,
}

impl ObjectCache {
    fn new(budget: usize) -> Self {
        Self {
            entries: HashMap::new(),
            bytes: 0,
            budget,
        }
    }

    fn get(&self, offset: u64) -> Option<(Rc<Object>, usize)> {
        self.entries
            .get(&offset)
            .map(|(obj, depth)| (Rc::clone(obj), *depth))
    }

    fn insert(&mut self, offset: u64, obj: Rc<Object>, depth: usize) {
        let sz = obj.data.len();
        if sz > self.budget {
            return;
        }
        if self.bytes.saturating_add(sz) > self.budget {
            self.entries.clear();
            self.bytes = 0;
        }
        self.bytes += sz;
        self.entries.insert(offset, (obj, depth));
    }
}

pub struct PackFile {
    data: Vec<u8>,
    object_count: u32,
    checksum: Oid,
    index: Option<PackIndex>,
    max_object_size: usize,
}

impl PackFile {
    pub fn open(pack_path: impl AsRef<Path>) -> Result<Self, PackError> {
        let (pack, idx) = resolve_pair_paths(pack_path.as_ref());
        let data = fs::read(&pack)?;
        let index = if idx.exists() {
            Some(PackIndex::from_file(&idx)?)
        } else {
            None
        };
        Self::parse(data, index)
    }

    pub fn open_with_idx(
        pack_path: impl AsRef<Path>,
        idx_path: impl AsRef<Path>,
    ) -> Result<Self, PackError> {
        let data = fs::read(pack_path)?;
        let index = PackIndex::from_file(idx_path)?;
        Self::parse(data, Some(index))
    }

    pub fn parse(data: Vec<u8>, index: Option<PackIndex>) -> Result<Self, PackError> {
        // 12-byte header + 20-byte trailing SHA-1 checksum
        if data.len() < 32 {
            return Err(PackError::UnexpectedEof);
        }
        if &data[0..4] != PACK_MAGIC {
            return Err(PackError::InvalidMagic("packfile"));
        }
        let version = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        if version != 2 {
            return Err(PackError::UnsupportedVersion(version));
        }
        let object_count = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);

        let trailer_start = data.len() - 20;
        let checksum = Oid::from_slice(&data[trailer_start..])?;
        let actual = Oid(sha1(&data[..trailer_start]));
        if actual != checksum {
            return Err(PackError::ChecksumMismatch {
                expected: checksum.to_hex(),
                actual: actual.to_hex(),
            });
        }

        if let Some(ref idx) = index {
            if idx.pack_checksum() != checksum {
                return Err(PackError::ChecksumMismatch {
                    expected: checksum.to_hex(),
                    actual: idx.pack_checksum().to_hex(),
                });
            }
            if idx.len() != object_count as usize {
                return Err(PackError::CorruptIndex(
                    "index object count does not match packfile header",
                ));
            }
        }

        Ok(Self {
            data,
            object_count,
            checksum,
            index,
            max_object_size: DEFAULT_MAX_OUTPUT,
        })
    }

    pub fn with_max_object_size(mut self, max_bytes: usize) -> Self {
        self.max_object_size = max_bytes;
        self
    }

    pub fn object_count(&self) -> u32 {
        self.object_count
    }

    pub fn checksum(&self) -> Oid {
        self.checksum
    }

    pub fn index(&self) -> Option<&PackIndex> {
        self.index.as_ref()
    }

    pub fn read_object(&self, oid: &Oid) -> Result<Object, PackError> {
        let idx = self
            .index
            .as_ref()
            .ok_or(PackError::CorruptIndex("pack index required for OID lookup"))?;
        let entry = idx.lookup(oid).ok_or(PackError::ObjectNotFound(*oid))?;
        let mut cache = ObjectCache::new(CACHE_BYTE_BUDGET);
        let (obj, _) = self.resolve_offset(entry.offset, &mut cache)?;
        let actual = git_object_hash(obj.kind, &obj.data);
        if actual != *oid {
            return Err(PackError::ChecksumMismatch {
                expected: oid.to_hex(),
                actual: actual.to_hex(),
            });
        }
        Ok((*obj).clone())
    }

    pub fn read_at_offset(&self, offset: u64) -> Result<Object, PackError> {
        let mut cache = ObjectCache::new(CACHE_BYTE_BUDGET);
        let (obj, _) = self.resolve_offset(offset, &mut cache)?;
        Ok((*obj).clone())
    }

    pub fn verify_all(&self) -> Result<VerifyReport, PackError> {
        let trailer_start = self.data.len() - 20;
        let mut cache = ObjectCache::new(CACHE_BYTE_BUDGET);

        let mut pos = 12usize;
        let mut commits = 0u32;
        let mut trees = 0u32;
        let mut blobs = 0u32;
        let mut tags = 0u32;
        let mut ofs_deltas = 0u32;
        let mut ref_deltas = 0u32;
        let mut max_delta_depth = 0usize;
        let mut unpacked_bytes = 0u64;

        for _ in 0..self.object_count {
            let entry_offset = pos as u64;
            let raw = self.read_entry_raw(entry_offset)?;
            let next_pos = raw.next_offset;

            let (obj, depth) = match raw.kind {
                EntryKind::Base(kind) => (
                    Rc::new(Object {
                        kind,
                        data: raw.payload,
                    }),
                    0usize,
                ),
                EntryKind::OfsDelta(base_offset) => {
                    ofs_deltas += 1;
                    let (base, base_depth) = self.resolve_offset(base_offset, &mut cache)?;
                    let depth = base_depth + 1;
                    if depth > MAX_DELTA_DEPTH {
                        return Err(PackError::DeltaDepthExceeded(MAX_DELTA_DEPTH));
                    }
                    let reconstructed =
                        apply_delta(&base.data, &raw.payload, self.max_object_size)?;
                    (
                        Rc::new(Object {
                            kind: base.kind,
                            data: reconstructed,
                        }),
                        depth,
                    )
                }
                EntryKind::RefDelta(base_oid) => {
                    ref_deltas += 1;
                    let base_offset = self.lookup_ref_base(&base_oid)?;
                    if base_offset == entry_offset {
                        return Err(PackError::DeltaCycle(entry_offset));
                    }
                    let (base, base_depth) = self.resolve_offset(base_offset, &mut cache)?;
                    let depth = base_depth + 1;
                    if depth > MAX_DELTA_DEPTH {
                        return Err(PackError::DeltaDepthExceeded(MAX_DELTA_DEPTH));
                    }
                    let reconstructed =
                        apply_delta(&base.data, &raw.payload, self.max_object_size)?;
                    (
                        Rc::new(Object {
                            kind: base.kind,
                            data: reconstructed,
                        }),
                        depth,
                    )
                }
            };

            if depth > max_delta_depth {
                max_delta_depth = depth;
            }
            match obj.kind {
                ObjectKind::Commit => commits += 1,
                ObjectKind::Tree => trees += 1,
                ObjectKind::Blob => blobs += 1,
                ObjectKind::Tag => tags += 1,
            }
            unpacked_bytes += obj.data.len() as u64;

            let oid = git_object_hash(obj.kind, &obj.data);
            if let Some(ref idx) = self.index {
                let idx_entry = idx.lookup(&oid).ok_or(PackError::ObjectNotFound(oid))?;
                if idx_entry.offset != entry_offset {
                    return Err(PackError::CorruptIndex(
                        "index offset does not match packfile entry offset",
                    ));
                }
                let actual_crc = crc32(&self.data[pos..next_pos]);
                if actual_crc != idx_entry.crc32 {
                    return Err(PackError::Crc32Mismatch {
                        oid,
                        expected: idx_entry.crc32,
                        actual: actual_crc,
                    });
                }
            }

            cache.insert(entry_offset, obj, depth);
            pos = next_pos;
        }

        if pos != trailer_start {
            return Err(PackError::CorruptPack(
                "trailing bytes between last object and pack checksum",
            ));
        }

        Ok(VerifyReport {
            pack_checksum: self.checksum,
            object_count: self.object_count,
            commits,
            trees,
            blobs,
            tags,
            ofs_deltas,
            ref_deltas,
            max_delta_depth,
            pack_bytes: self.data.len(),
            unpacked_bytes,
            idx_verified: self.index.is_some(),
        })
    }

    fn resolve_offset(
        &self,
        offset: u64,
        cache: &mut ObjectCache,
    ) -> Result<(Rc<Object>, usize), PackError> {
        if let Some(hit) = cache.get(offset) {
            return Ok(hit);
        }

        // Walk iteratively to the nearest cached or non-delta base, guarding cycles and depth.
        let mut visiting = HashSet::new();
        let mut chain: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut cur_offset = offset;

        let (mut base_obj, mut base_depth) = loop {
            if let Some(hit) = cache.get(cur_offset) {
                break hit;
            }
            if !visiting.insert(cur_offset) {
                return Err(PackError::DeltaCycle(cur_offset));
            }
            if chain.len() > MAX_DELTA_DEPTH {
                return Err(PackError::DeltaDepthExceeded(MAX_DELTA_DEPTH));
            }

            let raw = self.read_entry_raw(cur_offset)?;
            match raw.kind {
                EntryKind::Base(kind) => {
                    let obj = Rc::new(Object {
                        kind,
                        data: raw.payload,
                    });
                    cache.insert(cur_offset, Rc::clone(&obj), 0);
                    break (obj, 0);
                }
                EntryKind::OfsDelta(next_base) => {
                    chain.push((cur_offset, raw.payload));
                    cur_offset = next_base;
                }
                EntryKind::RefDelta(base_oid) => {
                    let next_base = self.lookup_ref_base(&base_oid)?;
                    chain.push((cur_offset, raw.payload));
                    cur_offset = next_base;
                }
            }
        };

        for (delta_offset, delta_payload) in chain.into_iter().rev() {
            base_depth += 1;
            if base_depth > MAX_DELTA_DEPTH {
                return Err(PackError::DeltaDepthExceeded(MAX_DELTA_DEPTH));
            }
            let reconstructed = apply_delta(&base_obj.data, &delta_payload, self.max_object_size)?;
            let next_obj = Rc::new(Object {
                kind: base_obj.kind,
                data: reconstructed,
            });
            cache.insert(delta_offset, Rc::clone(&next_obj), base_depth);
            base_obj = next_obj;
        }

        Ok((base_obj, base_depth))
    }

    fn lookup_ref_base(&self, base_oid: &Oid) -> Result<u64, PackError> {
        let idx = self
            .index
            .as_ref()
            .ok_or(PackError::CorruptPack("REF_DELTA requires a pack index"))?;
        idx.lookup(base_oid)
            .map(|e| e.offset)
            .ok_or(PackError::ObjectNotFound(*base_oid))
    }

    fn read_entry_raw(&self, offset: u64) -> Result<RawEntry, PackError> {
        let trailer_start = self.data.len() - 20;
        let mut pos = usize::try_from(offset)
            .map_err(|_| PackError::CorruptPack("entry offset exceeds usize"))?;
        if pos < 12 || pos >= trailer_start {
            return Err(PackError::CorruptPack("entry offset out of pack bounds"));
        }

        let first = self.read_byte(&mut pos, trailer_start)?;
        let raw_type = (first >> 4) & 0x07;
        let mut size = (first & 0x0f) as u64;
        let mut shift = 4u32;
        let mut b = first;
        while b & 0x80 != 0 {
            b = self.read_byte(&mut pos, trailer_start)?;
            if shift >= 64 || (shift == 60 && (b & 0x7f) > 0x0f) {
                return Err(PackError::CorruptPack("entry size varint overflow"));
            }
            size |= ((b & 0x7f) as u64) << shift;
            shift += 7;
        }

        let expected_size = usize::try_from(size).map_err(|_| PackError::OutputLimitExceeded {
            limit: self.max_object_size,
        })?;
        if expected_size > self.max_object_size {
            return Err(PackError::OutputLimitExceeded {
                limit: self.max_object_size,
            });
        }

        let kind = match raw_type {
            1 => EntryKind::Base(ObjectKind::Commit),
            2 => EntryKind::Base(ObjectKind::Tree),
            3 => EntryKind::Base(ObjectKind::Blob),
            4 => EntryKind::Base(ObjectKind::Tag),
            6 => {
                let mut ob = self.read_byte(&mut pos, trailer_start)?;
                let mut rel = (ob & 0x7f) as u64;
                while ob & 0x80 != 0 {
                    ob = self.read_byte(&mut pos, trailer_start)?;
                    rel = rel
                        .checked_add(1)
                        .and_then(|v| v.checked_mul(128))
                        .ok_or(PackError::CorruptPack("OFS_DELTA offset overflow"))?
                        | ((ob & 0x7f) as u64);
                }
                let base_offset = offset
                    .checked_sub(rel)
                    .filter(|&bo| bo >= 12 && bo < offset)
                    .ok_or(PackError::CorruptPack("invalid OFS_DELTA base offset"))?;
                EntryKind::OfsDelta(base_offset)
            }
            7 => {
                let end = pos.checked_add(20).ok_or(PackError::UnexpectedEof)?;
                if end > trailer_start {
                    return Err(PackError::UnexpectedEof);
                }
                let base_oid = Oid::from_slice(&self.data[pos..end])?;
                pos = end;
                EntryKind::RefDelta(base_oid)
            }
            other => return Err(PackError::InvalidObjectType(other)),
        };

        let (payload, consumed) = decompress_zlib(
            &self.data[pos..trailer_start],
            Some(expected_size),
            self.max_object_size,
        )?;
        if payload.len() != expected_size {
            return Err(PackError::CorruptPack(
                "decompressed payload size differs from pack header",
            ));
        }

        Ok(RawEntry {
            kind,
            payload,
            next_offset: pos + consumed,
        })
    }

    #[inline]
    fn read_byte(&self, pos: &mut usize, limit: usize) -> Result<u8, PackError> {
        if *pos >= limit {
            return Err(PackError::UnexpectedEof);
        }
        let b = self.data[*pos];
        *pos += 1;
        Ok(b)
    }
}

pub fn resolve_pair_paths(path: &Path) -> (PathBuf, PathBuf) {
    match path.extension().and_then(|e| e.to_str()) {
        Some("idx") => (path.with_extension("pack"), path.to_path_buf()),
        Some("pack") => (path.to_path_buf(), path.with_extension("idx")),
        _ => (path.to_path_buf(), path.with_extension("idx")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inflate::adler32;

    fn zlib_stored(data: &[u8]) -> Vec<u8> {
        assert!(data.len() <= u16::MAX as usize);
        let mut out = vec![0x78, 0x01, 0x01]; // zlib header + stored final block
        let len = data.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(data);
        out.extend_from_slice(&adler32(data).to_be_bytes());
        out
    }

    fn encode_entry_header(obj_type: u8, mut size: usize, out: &mut Vec<u8>) {
        let mut b = ((obj_type & 0x07) << 4) | ((size & 0x0f) as u8);
        size >>= 4;
        while size > 0 {
            out.push(b | 0x80);
            b = (size & 0x7f) as u8;
            size >>= 7;
        }
        out.push(b);
    }

    fn encode_ofs_delta(mut dist: u64, out: &mut Vec<u8>) {
        let mut bytes = vec![(dist & 0x7f) as u8];
        dist >>= 7;
        while dist > 0 {
            dist -= 1;
            bytes.push(0x80 | ((dist & 0x7f) as u8));
            dist >>= 7;
        }
        bytes.reverse();
        out.extend_from_slice(&bytes);
    }

    fn build_synthetic_pack_and_idx() -> (Vec<u8>, Vec<u8>, Oid, Oid, Oid) {
        // Object 1: Blob base
        let base_data = b"The quick brown fox jumps over the lazy dog.";
        let base_oid = git_object_hash(ObjectKind::Blob, base_data);

        // Object 2: OFS_DELTA -> replaces "lazy" with "fast"
        let target1 = b"The quick brown fox jumps over the fast dog.";
        let oid1 = git_object_hash(ObjectKind::Blob, target1);
        let mut delta1 = vec![
            base_data.len() as u8,
            target1.len() as u8,
            // Copy 35 bytes from offset 0 ("The quick brown fox jumps over the ")
            0x80 | 0x10,
            35,
            // Insert "fast"
            4,
        ];
        delta1.extend_from_slice(b"fast");
        // Copy 5 bytes from offset 39 (" dog.")
        delta1.extend_from_slice(&[0x80 | 0x01 | 0x10, 39, 5]);

        // Object 3: REF_DELTA referencing Object 2 -> appends "!"
        let target2 = b"The quick brown fox jumps over the fast dog.!";
        let oid2 = git_object_hash(ObjectKind::Blob, target2);
        let delta2 = vec![
            target1.len() as u8,
            target2.len() as u8,
            0x80 | 0x10,
            target1.len() as u8,
            1,
            b'!',
        ];

        let mut pack = Vec::new();
        pack.extend_from_slice(PACK_MAGIC);
        pack.extend_from_slice(&2u32.to_be_bytes());
        pack.extend_from_slice(&3u32.to_be_bytes());

        let off0 = pack.len();
        encode_entry_header(3, base_data.len(), &mut pack);
        pack.extend_from_slice(&zlib_stored(base_data));
        let crc0 = crc32(&pack[off0..]);

        let off1 = pack.len();
        encode_entry_header(6, delta1.len(), &mut pack);
        encode_ofs_delta((off1 - off0) as u64, &mut pack);
        pack.extend_from_slice(&zlib_stored(&delta1));
        let crc1 = crc32(&pack[off1..]);

        let off2 = pack.len();
        encode_entry_header(7, delta2.len(), &mut pack);
        pack.extend_from_slice(oid1.as_bytes());
        pack.extend_from_slice(&zlib_stored(&delta2));
        let crc2 = crc32(&pack[off2..]);

        let pack_cs = Oid(sha1(&pack));
        pack.extend_from_slice(pack_cs.as_bytes());

        // Build matching .idx v2
        let mut entries = [
            (base_oid, crc0, off0 as u64),
            (oid1, crc1, off1 as u64),
            (oid2, crc2, off2 as u64),
        ];
        entries.sort_by_key(|e| e.0);

        let mut idx = vec![0xff, b't', b'O', b'c'];
        idx.extend_from_slice(&2u32.to_be_bytes());
        let mut fanout = [0u32; 256];
        for &(oid, _, _) in &entries {
            for slot in &mut fanout[oid.0[0] as usize..] {
                *slot += 1;
            }
        }
        for v in fanout {
            idx.extend_from_slice(&v.to_be_bytes());
        }
        for &(oid, _, _) in &entries {
            idx.extend_from_slice(oid.as_bytes());
        }
        for &(_, c, _) in &entries {
            idx.extend_from_slice(&c.to_be_bytes());
        }
        for &(_, _, off) in &entries {
            idx.extend_from_slice(&(off as u32).to_be_bytes());
        }
        idx.extend_from_slice(pack_cs.as_bytes());
        let idx_cs = sha1(&idx);
        idx.extend_from_slice(&idx_cs);

        (pack, idx, base_oid, oid1, oid2)
    }

    #[test]
    fn verifies_ofs_and_ref_delta_chain() {
        let (pack_bytes, idx_bytes, base_oid, oid1, oid2) = build_synthetic_pack_and_idx();
        let idx = PackIndex::parse(&idx_bytes).unwrap();
        let pack = PackFile::parse(pack_bytes, Some(idx)).unwrap();

        let report = pack.verify_all().unwrap();
        assert_eq!(report.object_count, 3);
        assert_eq!(report.blobs, 3);
        assert_eq!(report.ofs_deltas, 1);
        assert_eq!(report.ref_deltas, 1);
        assert_eq!(report.max_delta_depth, 2);
        assert!(report.idx_verified);

        assert_eq!(
            pack.read_object(&base_oid).unwrap().data,
            b"The quick brown fox jumps over the lazy dog."
        );
        assert_eq!(
            pack.read_object(&oid1).unwrap().data,
            b"The quick brown fox jumps over the fast dog."
        );
        assert_eq!(
            pack.read_object(&oid2).unwrap().data,
            b"The quick brown fox jumps over the fast dog.!"
        );
    }

    #[test]
    fn detects_ref_delta_cycle() {
        let oid_a = Oid(sha1(b"cycle-a"));
        let oid_b = Oid(sha1(b"cycle-b"));
        let dummy_delta = [0u8, 0];

        let mut pack = Vec::new();
        pack.extend_from_slice(PACK_MAGIC);
        pack.extend_from_slice(&2u32.to_be_bytes());
        pack.extend_from_slice(&2u32.to_be_bytes());

        let off_a = pack.len();
        encode_entry_header(7, dummy_delta.len(), &mut pack);
        pack.extend_from_slice(oid_b.as_bytes());
        pack.extend_from_slice(&zlib_stored(&dummy_delta));
        let crc_a = crc32(&pack[off_a..]);

        let off_b = pack.len();
        encode_entry_header(7, dummy_delta.len(), &mut pack);
        pack.extend_from_slice(oid_a.as_bytes());
        pack.extend_from_slice(&zlib_stored(&dummy_delta));
        let crc_b = crc32(&pack[off_b..]);

        let pack_cs = Oid(sha1(&pack));
        pack.extend_from_slice(pack_cs.as_bytes());

        let mut entries = [(oid_a, crc_a, off_a as u64), (oid_b, crc_b, off_b as u64)];
        entries.sort_by_key(|e| e.0);

        let mut idx = vec![0xff, b't', b'O', b'c'];
        idx.extend_from_slice(&2u32.to_be_bytes());
        let mut fanout = [0u32; 256];
        for &(oid, _, _) in &entries {
            for slot in &mut fanout[oid.0[0] as usize..] {
                *slot += 1;
            }
        }
        for v in fanout {
            idx.extend_from_slice(&v.to_be_bytes());
        }
        for &(oid, _, _) in &entries {
            idx.extend_from_slice(oid.as_bytes());
        }
        for &(_, c, _) in &entries {
            idx.extend_from_slice(&c.to_be_bytes());
        }
        for &(_, _, off) in &entries {
            idx.extend_from_slice(&(off as u32).to_be_bytes());
        }
        idx.extend_from_slice(pack_cs.as_bytes());
        let idx_cs = sha1(&idx);
        idx.extend_from_slice(&idx_cs);

        let idx_parsed = PackIndex::parse(&idx).unwrap();
        let pack_parsed = PackFile::parse(pack, Some(idx_parsed)).unwrap();
        assert!(matches!(
            pack_parsed.read_object(&oid_a),
            Err(PackError::DeltaCycle(_))
        ));
    }

    #[test]
    fn rejects_corrupt_pack_checksum_and_truncation() {
        let (mut pack_bytes, idx_bytes, _, _, _) = build_synthetic_pack_and_idx();
        let idx = PackIndex::parse(&idx_bytes).unwrap();
        let last = pack_bytes.len() - 1;
        pack_bytes[last] ^= 0xff;
        assert!(matches!(
            PackFile::parse(pack_bytes.clone(), Some(idx)),
            Err(PackError::ChecksumMismatch { .. })
        ));
        assert!(matches!(
            PackFile::parse(pack_bytes[..10].to_vec(), None),
            Err(PackError::UnexpectedEof)
        ));
    }
}
