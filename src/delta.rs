use crate::PackError;

pub fn apply_delta(base: &[u8], delta: &[u8], max_output: usize) -> Result<Vec<u8>, PackError> {
    let mut pos = 0usize;
    let src_size = read_varint(delta, &mut pos)?;
    if src_size != base.len() {
        return Err(PackError::InvalidDelta("base size mismatch"));
    }

    let dst_size = read_varint(delta, &mut pos)?;
    if dst_size > max_output {
        return Err(PackError::OutputLimitExceeded { limit: max_output });
    }

    let mut out = Vec::with_capacity(dst_size);

    while pos < delta.len() {
        let cmd = delta[pos];
        pos += 1;

        if cmd & 0x80 != 0 {
            let mut offset = 0usize;
            let mut size = 0usize;

            if cmd & 0x01 != 0 {
                offset |= read_byte(delta, &mut pos)? as usize;
            }
            if cmd & 0x02 != 0 {
                offset |= (read_byte(delta, &mut pos)? as usize) << 8;
            }
            if cmd & 0x04 != 0 {
                offset |= (read_byte(delta, &mut pos)? as usize) << 16;
            }
            if cmd & 0x08 != 0 {
                offset |= (read_byte(delta, &mut pos)? as usize) << 24;
            }

            if cmd & 0x10 != 0 {
                size |= read_byte(delta, &mut pos)? as usize;
            }
            if cmd & 0x20 != 0 {
                size |= (read_byte(delta, &mut pos)? as usize) << 8;
            }
            if cmd & 0x40 != 0 {
                size |= (read_byte(delta, &mut pos)? as usize) << 16;
            }

            if size == 0 {
                size = 0x10000;
            }

            let src_end = offset
                .checked_add(size)
                .ok_or(PackError::InvalidDelta("copy range overflow"))?;
            if src_end > base.len() {
                return Err(PackError::InvalidDelta("copy range out of base bounds"));
            }

            let new_len = out
                .len()
                .checked_add(size)
                .ok_or(PackError::InvalidDelta("target size overflow"))?;
            if new_len > dst_size {
                return Err(PackError::InvalidDelta("copy exceeds target size"));
            }

            out.extend_from_slice(&base[offset..src_end]);
        } else if cmd > 0 {
            let len = cmd as usize;
            let end = pos
                .checked_add(len)
                .ok_or(PackError::InvalidDelta("insert length overflow"))?;
            if end > delta.len() {
                return Err(PackError::UnexpectedEof);
            }

            let new_len = out
                .len()
                .checked_add(len)
                .ok_or(PackError::InvalidDelta("target size overflow"))?;
            if new_len > dst_size {
                return Err(PackError::InvalidDelta("insert exceeds target size"));
            }

            out.extend_from_slice(&delta[pos..end]);
            pos = end;
        } else {
            return Err(PackError::InvalidDelta("reserved delta opcode 0x00"));
        }
    }

    if out.len() != dst_size {
        return Err(PackError::InvalidDelta("reconstructed size mismatch"));
    }

    Ok(out)
}

fn read_byte(buf: &[u8], pos: &mut usize) -> Result<u8, PackError> {
    let &b = buf.get(*pos).ok_or(PackError::UnexpectedEof)?;
    *pos += 1;
    Ok(b)
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<usize, PackError> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        let b = read_byte(buf, pos)?;
        if shift >= 64 || (shift == 63 && (b & 0x7f) > 1) {
            return Err(PackError::InvalidDelta("varint overflow"));
        }
        val |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return usize::try_from(val)
                .map_err(|_| PackError::InvalidDelta("varint exceeds usize"));
        }
        shift += 7;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_varint(mut n: usize, out: &mut Vec<u8>) {
        loop {
            let mut b = (n & 0x7f) as u8;
            n >>= 7;
            if n != 0 {
                b |= 0x80;
            }
            out.push(b);
            if n == 0 {
                break;
            }
        }
    }

    #[test]
    fn copy_and_insert() {
        let base = b"hello world, this is git delta";
        let mut delta = Vec::new();
        encode_varint(base.len(), &mut delta);
        encode_varint(24, &mut delta);
        // Copy "hello " (offset 0, size 6)
        delta.push(0x80 | 0x10);
        delta.push(6);
        // Insert "rust " (5 bytes)
        delta.push(5);
        delta.extend_from_slice(b"rust ");
        // Copy "this is " (offset 13, size 8)
        delta.push(0x80 | 0x01 | 0x10);
        delta.push(13);
        delta.push(8);
        // Insert "fast!" (5 bytes)
        delta.push(5);
        delta.extend_from_slice(b"fast!");

        let out = apply_delta(base, &delta, 1024).unwrap();
        assert_eq!(out, b"hello rust this is fast!");
    }

    #[test]
    fn copy_zero_size_means_64k() {
        let base: Vec<u8> = (0..0x10000).map(|i| (i & 0xff) as u8).collect();
        let mut delta = Vec::new();
        encode_varint(base.len(), &mut delta);
        encode_varint(0x10000, &mut delta);
        // Copy with no offset or size bytes -> offset=0, size=0x10000
        delta.push(0x80);

        let out = apply_delta(&base, &delta, 0x20000).unwrap();
        assert_eq!(out, base);
    }

    #[test]
    fn rejects_corrupt_deltas() {
        // Base size mismatch
        assert!(matches!(
            apply_delta(b"abc", &[4, 3, 3, b'a', b'b', b'c'], 1024),
            Err(PackError::InvalidDelta(_))
        ));
        // Reserved opcode 0
        assert!(matches!(
            apply_delta(b"abc", &[3, 3, 0], 1024),
            Err(PackError::InvalidDelta(_))
        ));
        // Copy out of bounds
        assert!(matches!(
            apply_delta(b"abc", &[3, 5, 0x80 | 0x10, 5], 1024),
            Err(PackError::InvalidDelta(_))
        ));
        // Truncated insert
        assert!(matches!(
            apply_delta(b"abc", &[3, 5, 5, b'a', b'b'], 1024),
            Err(PackError::UnexpectedEof)
        ));
        // Target size mismatch
        assert!(matches!(
            apply_delta(b"abc", &[3, 5, 2, b'a', b'b'], 1024),
            Err(PackError::InvalidDelta(_))
        ));
        // Output limit exceeded
        assert!(matches!(
            apply_delta(b"abc", &[3, 100, 3, b'a', b'b', b'c'], 50),
            Err(PackError::OutputLimitExceeded { limit: 50 })
        ));
    }
}
