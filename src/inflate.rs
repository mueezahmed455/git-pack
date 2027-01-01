use std::sync::OnceLock;

use crate::PackError;

pub const DEFAULT_MAX_OUTPUT: usize = 256 * 1024 * 1024;

const FAST_BITS: u32 = 9;
const FAST_SIZE: usize = 1 << FAST_BITS;
const FAST_MASK: u64 = (FAST_SIZE - 1) as u64;

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

const CODE_LEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// Decompresses a single RFC 1950 zlib stream from the prefix of `input`.
/// Returns `(decompressed_bytes, bytes_consumed_from_input)`.
pub fn decompress_zlib(
    input: &[u8],
    expected_size: Option<usize>,
    max_output: usize,
) -> Result<(Vec<u8>, usize), PackError> {
    if input.len() < 6 {
        return Err(PackError::UnexpectedEof);
    }

    let cmf = input[0];
    let flg = input[1];
    let hdr = u16::from_be_bytes([cmf, flg]);
    let cm = cmf & 0x0f;
    let cinfo = cmf >> 4;
    let fdict = (flg & 0x20) != 0;

    if cm != 8 || cinfo > 7 || !hdr.is_multiple_of(31) || fdict {
        return Err(PackError::InvalidZlibHeader(hdr));
    }

    let (out, deflate_consumed) = inflate_raw(&input[2..], expected_size, max_output)?;
    let adler_pos = 2usize
        .checked_add(deflate_consumed)
        .ok_or(PackError::UnexpectedEof)?;
    let end_pos = adler_pos.checked_add(4).ok_or(PackError::UnexpectedEof)?;
    if end_pos > input.len() {
        return Err(PackError::UnexpectedEof);
    }

    let expected_adler = u32::from_be_bytes([
        input[adler_pos],
        input[adler_pos + 1],
        input[adler_pos + 2],
        input[adler_pos + 3],
    ]);
    let actual_adler = adler32(&out);
    if actual_adler != expected_adler {
        return Err(PackError::Adler32Mismatch {
            expected: expected_adler,
            actual: actual_adler,
        });
    }

    Ok((out, end_pos))
}

/// Decompresses a single RFC 1951 raw DEFLATE stream from the prefix of `input`.
/// Returns `(decompressed_bytes, bytes_consumed_from_input)`.
pub fn inflate_raw(
    input: &[u8],
    expected_size: Option<usize>,
    max_output: usize,
) -> Result<(Vec<u8>, usize), PackError> {
    let cap = expected_size.unwrap_or(0).min(max_output);
    let mut out = Vec::with_capacity(cap);
    let mut br = BitReader::new(input);

    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;

        match btype {
            0 => inflate_stored(&mut br, &mut out, max_output)?,
            1 => {
                let (litlen, dist) = fixed_tables();
                inflate_huffman(&mut br, litlen, dist, &mut out, max_output)?;
            }
            2 => {
                let (litlen, dist) = decode_dynamic_tables(&mut br)?;
                inflate_huffman(&mut br, &litlen, &dist, &mut out, max_output)?;
            }
            _ => return Err(PackError::CorruptDeflate("reserved block type 3")),
        }

        if bfinal != 0 {
            break;
        }
    }

    let consumed = br.rewind_aligned();
    Ok((out, consumed))
}

fn inflate_stored(
    br: &mut BitReader<'_>,
    out: &mut Vec<u8>,
    max_output: usize,
) -> Result<(), PackError> {
    let hdr = br.read_aligned_bytes(4)?;
    let len = u16::from_le_bytes([hdr[0], hdr[1]]);
    let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
    if len != !nlen {
        return Err(PackError::CorruptDeflate("stored block length complement mismatch"));
    }

    let len_usize = len as usize;
    let new_len = out
        .len()
        .checked_add(len_usize)
        .ok_or(PackError::OutputLimitExceeded { limit: max_output })?;
    if new_len > max_output {
        return Err(PackError::OutputLimitExceeded { limit: max_output });
    }

    let block = br.read_aligned_bytes(len_usize)?;
    out.extend_from_slice(block);
    Ok(())
}

fn decode_dynamic_tables(br: &mut BitReader<'_>) -> Result<(HuffmanTable, HuffmanTable), PackError> {
    let hlit = br.read_bits(5)? as usize + 257;
    let hdist = br.read_bits(5)? as usize + 1;
    let hclen = br.read_bits(4)? as usize + 4;

    if hlit > 286 || hdist > 30 {
        return Err(PackError::CorruptDeflate("invalid HLIT or HDIST"));
    }

    let mut code_lengths = [0u8; 19];
    for &idx in &CODE_LEN_ORDER[..hclen] {
        code_lengths[idx] = br.read_bits(3)? as u8;
    }
    let cl_table = HuffmanTable::build(&code_lengths, false)?;

    let total = hlit + hdist;
    let mut lengths = Vec::with_capacity(total);

    while lengths.len() < total {
        let sym = cl_table.decode(br)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let prev = *lengths
                    .last()
                    .ok_or(PackError::CorruptDeflate("repeat code 16 with no previous length"))?;
                let repeat = br.read_bits(2)? as usize + 3;
                if lengths.len() + repeat > total {
                    return Err(PackError::CorruptDeflate("code length repeat overflow"));
                }
                lengths.resize(lengths.len() + repeat, prev);
            }
            17 => {
                let repeat = br.read_bits(3)? as usize + 3;
                if lengths.len() + repeat > total {
                    return Err(PackError::CorruptDeflate("zero repeat 17 overflow"));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            18 => {
                let repeat = br.read_bits(7)? as usize + 11;
                if lengths.len() + repeat > total {
                    return Err(PackError::CorruptDeflate("zero repeat 18 overflow"));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            _ => return Err(PackError::CorruptDeflate("invalid code-length symbol")),
        }
    }

    let litlen_lengths = &lengths[..hlit];
    if litlen_lengths[256] == 0 {
        return Err(PackError::CorruptDeflate("missing end-of-block symbol 256"));
    }
    let dist_lengths = &lengths[hlit..];

    let litlen = HuffmanTable::build(litlen_lengths, false)?;
    let dist = HuffmanTable::build(dist_lengths, true)?;
    Ok((litlen, dist))
}

fn inflate_huffman(
    br: &mut BitReader<'_>,
    litlen: &HuffmanTable,
    dist: &HuffmanTable,
    out: &mut Vec<u8>,
    max_output: usize,
) -> Result<(), PackError> {
    loop {
        let sym = litlen.decode(br)?;
        if sym < 256 {
            if out.len() >= max_output {
                return Err(PackError::OutputLimitExceeded { limit: max_output });
            }
            out.push(sym as u8);
        } else if sym == 256 {
            return Ok(());
        } else {
            let len_idx = (sym - 257) as usize;
            if len_idx >= LENGTH_BASE.len() {
                return Err(PackError::CorruptDeflate("invalid length symbol"));
            }
            let extra_len = LENGTH_EXTRA[len_idx] as u32;
            let length = LENGTH_BASE[len_idx] as usize + br.read_bits(extra_len)? as usize;

            let dist_sym = dist.decode(br)? as usize;
            if dist_sym >= DIST_BASE.len() {
                return Err(PackError::CorruptDeflate("invalid distance symbol"));
            }
            let extra_dist = DIST_EXTRA[dist_sym] as u32;
            let distance = DIST_BASE[dist_sym] as usize + br.read_bits(extra_dist)? as usize;

            if distance == 0 || distance > out.len() {
                return Err(PackError::CorruptDeflate("LZ77 distance exceeds output"));
            }

            let new_len = out
                .len()
                .checked_add(length)
                .ok_or(PackError::OutputLimitExceeded { limit: max_output })?;
            if new_len > max_output {
                return Err(PackError::OutputLimitExceeded { limit: max_output });
            }

            let start = out.len() - distance;
            if distance >= length {
                out.extend_from_within(start..start + length);
            } else {
                out.reserve(length);
                for i in 0..length {
                    let b = out[start + i];
                    out.push(b);
                }
            }
        }
    }
}

fn fixed_tables() -> &'static (HuffmanTable, HuffmanTable) {
    static FIXED: OnceLock<(HuffmanTable, HuffmanTable)> = OnceLock::new();
    FIXED.get_or_init(|| {
        let mut litlen_lens = [0u8; 288];
        litlen_lens[0..=143].fill(8);
        litlen_lens[144..=255].fill(9);
        litlen_lens[256..=279].fill(7);
        litlen_lens[280..=287].fill(8);
        let dist_lens = [5u8; 32];
        let litlen = HuffmanTable::build(&litlen_lens, false).expect("valid fixed litlen table");
        let dist = HuffmanTable::build(&dist_lens, false).expect("valid fixed dist table");
        (litlen, dist)
    })
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u64,
    bit_cnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    #[inline]
    fn refill(&mut self) {
        while self.bit_cnt <= 56 && self.pos < self.data.len() {
            self.bit_buf |= (self.data[self.pos] as u64) << self.bit_cnt;
            self.bit_cnt += 8;
            self.pos += 1;
        }
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> Result<u32, PackError> {
        if n == 0 {
            return Ok(0);
        }
        if self.bit_cnt < n {
            self.refill();
            if self.bit_cnt < n {
                return Err(PackError::UnexpectedEof);
            }
        }
        let val = (self.bit_buf & ((1u64 << n) - 1)) as u32;
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Ok(val)
    }

    fn rewind_aligned(&mut self) -> usize {
        let drop = self.bit_cnt & 7;
        self.bit_buf >>= drop;
        self.bit_cnt -= drop;
        let unread_bytes = (self.bit_cnt / 8) as usize;
        self.pos -= unread_bytes;
        self.bit_buf = 0;
        self.bit_cnt = 0;
        self.pos
    }

    fn read_aligned_bytes(&mut self, len: usize) -> Result<&'a [u8], PackError> {
        let start = self.rewind_aligned();
        let end = start.checked_add(len).ok_or(PackError::UnexpectedEof)?;
        if end > self.data.len() {
            return Err(PackError::UnexpectedEof);
        }
        self.pos = end;
        Ok(&self.data[start..end])
    }
}

struct HuffmanTable {
    fast: [u16; FAST_SIZE],
    counts: [u16; 16],
    first_code: [u32; 16],
    first_sym: [u16; 16],
    symbols: Vec<u16>,
    max_len: u8,
}

impl HuffmanTable {
    fn build(lengths: &[u8], allow_empty: bool) -> Result<Self, PackError> {
        let mut counts = [0u16; 16];
        let mut max_len = 0u8;
        let mut total_codes = 0usize;

        for &len in lengths {
            if len > 15 {
                return Err(PackError::CorruptDeflate("huffman code length > 15"));
            }
            if len > 0 {
                counts[len as usize] += 1;
                total_codes += 1;
                if len > max_len {
                    max_len = len;
                }
            }
        }

        if total_codes == 0 {
            if allow_empty {
                return Ok(Self {
                    fast: [0; FAST_SIZE],
                    counts,
                    first_code: [0; 16],
                    first_sym: [0; 16],
                    symbols: Vec::new(),
                    max_len: 0,
                });
            }
            return Err(PackError::CorruptDeflate("empty huffman tree"));
        }

        let mut left: i32 = 1;
        for &cnt in &counts[1..=15] {
            left <<= 1;
            left -= cnt as i32;
            if left < 0 {
                return Err(PackError::CorruptDeflate("oversubscribed huffman tree"));
            }
        }
        // RFC 1951 / zlib permits an incomplete tree with a single 1-bit code.
        if left > 0 && !(total_codes == 1 && counts[1] == 1) {
            return Err(PackError::CorruptDeflate("incomplete huffman tree"));
        }

        let mut first_code = [0u32; 16];
        let mut first_sym = [0u16; 16];
        let mut next_sym = [0u16; 16];
        let mut code = 0u32;
        let mut sym_offset = 0u16;

        for len in 1..=15 {
            first_code[len] = code;
            first_sym[len] = sym_offset;
            next_sym[len] = sym_offset;
            sym_offset += counts[len];
            code = (code + counts[len] as u32) << 1;
        }

        let mut fast = [0u16; FAST_SIZE];
        let mut symbols = vec![0u16; total_codes];
        let mut next_code = first_code;

        for (sym, &len) in lengths.iter().enumerate() {
            if len == 0 {
                continue;
            }
            let l = len as usize;
            let c = next_code[l];
            next_code[l] += 1;
            let slot = next_sym[l] as usize;
            next_sym[l] += 1;
            symbols[slot] = sym as u16;

            if l <= FAST_BITS as usize {
                let rev = reverse_bits(c, len as u32) as usize;
                let step = 1usize << l;
                let entry = ((len as u16) << 10) | (sym as u16);
                let mut i = rev;
                while i < FAST_SIZE {
                    fast[i] = entry;
                    i += step;
                }
            }
        }

        Ok(Self {
            fast,
            counts,
            first_code,
            first_sym,
            symbols,
            max_len,
        })
    }

    #[inline]
    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, PackError> {
        if self.max_len == 0 {
            return Err(PackError::CorruptDeflate("symbol decoded from empty tree"));
        }
        if br.bit_cnt < FAST_BITS {
            br.refill();
        }
        let entry = self.fast[(br.bit_buf & FAST_MASK) as usize];
        if entry != 0 {
            let len = (entry >> 10) as u32;
            if len > br.bit_cnt {
                return Err(PackError::UnexpectedEof);
            }
            br.bit_buf >>= len;
            br.bit_cnt -= len;
            return Ok(entry & 0x03ff);
        }

        let mut code = 0u32;
        for len in 1..=(self.max_len as usize) {
            code = (code << 1) | br.read_bits(1)?;
            let first = self.first_code[len];
            let cnt = self.counts[len] as u32;
            if code >= first && code - first < cnt {
                let idx = self.first_sym[len] as usize + (code - first) as usize;
                return Ok(self.symbols[idx]);
            }
        }
        Err(PackError::CorruptDeflate("invalid huffman code"))
    }
}

#[inline]
fn reverse_bits(code: u32, len: u32) -> u32 {
    code.reverse_bits() >> (32 - len)
}

pub fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut s1 = 1u32;
    let mut s2 = 0u32;

    // 5552 is the largest chunk size before s2 can overflow u32.
    for chunk in data.chunks(5552) {
        for &b in chunk {
            s1 += b as u32;
            s2 += s1;
        }
        s1 %= MOD;
        s2 %= MOD;
    }
    (s2 << 16) | s1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap_zlib(deflate: &[u8], uncompressed: &[u8]) -> Vec<u8> {
        let mut out = vec![0x78, 0x9c];
        out.extend_from_slice(deflate);
        out.extend_from_slice(&adler32(uncompressed).to_be_bytes());
        out
    }

    struct BitWriter {
        bytes: Vec<u8>,
        buf: u64,
        cnt: u32,
    }

    impl BitWriter {
        fn new() -> Self {
            Self {
                bytes: Vec::new(),
                buf: 0,
                cnt: 0,
            }
        }

        fn write_bits(&mut self, val: u32, n: u32) {
            self.buf |= (val as u64) << self.cnt;
            self.cnt += n;
            while self.cnt >= 8 {
                self.bytes.push((self.buf & 0xff) as u8);
                self.buf >>= 8;
                self.cnt -= 8;
            }
        }

        fn write_code_msb(&mut self, code: u32, len: u32) {
            self.write_bits(reverse_bits(code, len), len);
        }

        fn finish(mut self) -> Vec<u8> {
            if self.cnt > 0 {
                self.bytes.push((self.buf & 0xff) as u8);
            }
            self.bytes
        }
    }

    #[test]
    fn stored_block_and_concatenation() {
        let msg1 = b"stored block payload";
        let mut d1 = vec![0x01]; // bfinal=1, btype=00
        let len1 = msg1.len() as u16;
        d1.extend_from_slice(&len1.to_le_bytes());
        d1.extend_from_slice(&(!len1).to_le_bytes());
        d1.extend_from_slice(msg1);
        let z1 = wrap_zlib(&d1, msg1);

        let msg2 = b"second stream right after";
        let mut d2 = vec![0x01];
        let len2 = msg2.len() as u16;
        d2.extend_from_slice(&len2.to_le_bytes());
        d2.extend_from_slice(&(!len2).to_le_bytes());
        d2.extend_from_slice(msg2);
        let z2 = wrap_zlib(&d2, msg2);

        let mut combined = z1.clone();
        combined.extend_from_slice(&z2);
        combined.extend_from_slice(b"trailing");

        let (out1, c1) = decompress_zlib(&combined, Some(msg1.len()), DEFAULT_MAX_OUTPUT).unwrap();
        assert_eq!(out1, msg1);
        assert_eq!(c1, z1.len());

        let (out2, c2) =
            decompress_zlib(&combined[c1..], Some(msg2.len()), DEFAULT_MAX_OUTPUT).unwrap();
        assert_eq!(out2, msg2);
        assert_eq!(c2, z2.len());
    }

    #[test]
    fn fixed_huffman_with_overlapping_rle_match() {
        // Encode "ab" followed by LZ77 length=10, dist=2 -> "abababababab"
        let mut bw = BitWriter::new();
        bw.write_bits(1, 1); // bfinal
        bw.write_bits(1, 2); // btype=01 fixed
        // Literal 'a' (97): fixed code 0x30 + 97 = 0x91 (8 bits)
        bw.write_code_msb(0x30 + b'a' as u32, 8);
        // Literal 'b' (98): fixed code 0x30 + 98 = 0x92 (8 bits)
        bw.write_code_msb(0x30 + b'b' as u32, 8);
        // Length 10 -> symbol 264 -> fixed code 264 - 256 = 8 (7 bits), 0 extra bits
        bw.write_code_msb(8, 7);
        // Distance 2 -> symbol 1 -> 5-bit fixed code 1
        bw.write_code_msb(1, 5);
        // EOB 256 -> fixed code 0 (7 bits)
        bw.write_code_msb(0, 7);

        let deflate = bw.finish();
        let expected = b"abababababab";
        let z = wrap_zlib(&deflate, expected);

        let (out, consumed) = decompress_zlib(&z, Some(expected.len()), DEFAULT_MAX_OUTPUT).unwrap();
        assert_eq!(out, expected);
        assert_eq!(consumed, z.len());
    }

    #[test]
    fn dynamic_huffman_with_rle_code_lengths() {
        // Build a dynamic block emitting "AAAABBBBCCCCDDDD" using RLE symbols 16, 17, 18.
        // Litlen alphabet: HLIT=257 (0..=256).
        // Non-zero symbols: 'A'(65)..='D'(68) len=3, EOB(256) len=1 -> Kraft sum 4*(1/8)+1/2 = 1.0!
        // Dist alphabet: HDIST=1 (symbol 0 len=0 -> empty dist tree).
        // Code-length alphabet uses symbols: 0(len=2), 1(len=3), 3(len=3), 16(len=3), 17(len=3), 18(len=2)
        // Kraft sum: 2*(1/4) + 4*(1/8) = 1.0!
        // CODE_LEN_ORDER: [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]
        //                  3   3   2   2  0  0  0  0  0   0  0   0  0   3  0   0  0   3  0 -> hclen=18
        // Canonical codes for cl_table:
        // len 2: sym 0 -> 00, sym 18 -> 01
        // len 3: sym 1 -> 100, sym 3 -> 101, sym 16 -> 110, sym 17 -> 111
        let mut bw = BitWriter::new();
        bw.write_bits(1, 1); // bfinal
        bw.write_bits(2, 2); // btype=10 dynamic
        bw.write_bits(0, 5); // HLIT = 257
        bw.write_bits(0, 5); // HDIST = 1
        bw.write_bits(14, 4); // HCLEN = 18

        let cl_order_vals = [3u32, 3, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 3];
        for &v in &cl_order_vals {
            bw.write_bits(v, 3);
        }

        // Emit 65 zeros (0..=64): symbol 18 with extra = 65 - 11 = 54
        bw.write_code_msb(0b01, 2);
        bw.write_bits(54, 7);
        // Emit 'A'(65) = 3, then repeat previous 3 times via symbol 16 (extra=0 -> repeat 3) for 'B','C','D'
        bw.write_code_msb(0b101, 3);
        bw.write_code_msb(0b110, 3);
        bw.write_bits(0, 2);
        // Emit 187 zeros (69..=255): 138 (sym 18, extra 127) + 45 (sym 18, extra 34) + 4 (sym 17, extra 1)
        bw.write_code_msb(0b01, 2);
        bw.write_bits(127, 7);
        bw.write_code_msb(0b01, 2);
        bw.write_bits(34, 7);
        bw.write_code_msb(0b111, 3);
        bw.write_bits(1, 3);
        // Emit EOB(256) = 1
        bw.write_code_msb(0b100, 3);
        // Emit dist(0) = 0
        bw.write_code_msb(0b00, 2);

        // Litlen canonical codes: EOB(256)->0 (1b), 'A'->100, 'B'->101, 'C'->110, 'D'->111 (3b)
        for code in [0b100u32, 0b101, 0b110, 0b111] {
            for _ in 0..4 {
                bw.write_code_msb(code, 3);
            }
        }
        bw.write_code_msb(0b0, 1); // EOB

        let deflate = bw.finish();
        let expected = b"AAAABBBBCCCCDDDD";
        let z = wrap_zlib(&deflate, expected);

        let (out, consumed) = decompress_zlib(&z, Some(expected.len()), DEFAULT_MAX_OUTPUT).unwrap();
        assert_eq!(out, expected);
        assert_eq!(consumed, z.len());
    }

    #[test]
    fn rejects_malformed_streams() {
        // Bad zlib header
        assert!(matches!(
            decompress_zlib(&[0x78, 0x00, 0, 0, 0, 0], None, 1024),
            Err(PackError::InvalidZlibHeader(_))
        ));
        // FDICT set (0x78bb passes mod 31 check: 0x78bb = 30907 = 31 * 997)
        assert!(matches!(
            decompress_zlib(&[0x78, 0xbb, 0, 0, 0, 0], None, 1024),
            Err(PackError::InvalidZlibHeader(_))
        ));
        // Bad Adler-32
        let mut z = wrap_zlib(&[0x01, 0x01, 0x00, 0xfe, 0xff, b'x'], b"x");
        let last = z.len() - 1;
        z[last] ^= 1;
        assert!(matches!(
            decompress_zlib(&z, None, 1024),
            Err(PackError::Adler32Mismatch { .. })
        ));
        // Stored block complement mismatch
        let bad_stored = wrap_zlib(&[0x01, 0x02, 0x00, 0x00, 0x00, b'a', b'b'], b"ab");
        assert!(matches!(
            decompress_zlib(&bad_stored, None, 1024),
            Err(PackError::CorruptDeflate(_))
        ));
        // Reserved block type 3 (bfinal=1, btype=11 -> 0x07)
        let bad_btype = wrap_zlib(&[0x07], b"");
        assert!(matches!(
            decompress_zlib(&bad_btype, None, 1024),
            Err(PackError::CorruptDeflate(_))
        ));
        // Truncated
        assert!(matches!(
            decompress_zlib(&[0x78, 0x9c], None, 1024),
            Err(PackError::UnexpectedEof)
        ));
        // Output limit exceeded
        let z_ok = wrap_zlib(&[0x01, 0x04, 0x00, 0xfb, 0xff, b'a', b'b', b'c', b'd'], b"abcd");
        assert!(matches!(
            decompress_zlib(&z_ok, None, 3),
            Err(PackError::OutputLimitExceeded { limit: 3 })
        ));
    }
}
