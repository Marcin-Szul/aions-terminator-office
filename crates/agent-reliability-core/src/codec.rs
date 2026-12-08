//! Minimal deterministic binary codec used by checkpoint serialization.
//!
//! All integers are little-endian. Decoding is bounds-checked and allocation-capped;
//! malformed input produces [`CoreError::Codec`] or
//! [`CoreError::CheckpointCorrupted`], never a panic.

use crate::error::{CoreError, CoreResult};

pub const MAX_STR: u32 = 1 << 20;
pub const MAX_BYTES: u32 = 1 << 26;
pub const MAX_COUNT: u32 = 1_000_000;

#[derive(Default)]
pub struct BufWriter {
    buf: Vec<u8>,
}

impl BufWriter {
    pub fn new() -> Self {
        Self { buf: Vec::with_capacity(4096) }
    }
    pub fn put_u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    pub fn put_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn put_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn put_bool(&mut self, v: bool) {
        self.buf.push(if v { 1 } else { 0 });
    }
    pub fn put_bytes(&mut self, v: &[u8]) {
        self.put_u32(v.len() as u32);
        self.buf.extend_from_slice(v);
    }
    pub fn put_str(&mut self, v: &str) {
        self.put_bytes(v.as_bytes());
    }
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

pub struct BufReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BufReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, n: usize) -> CoreResult<&'a [u8]> {
        if self.pos + n > self.data.len() {
            return Err(CoreError::Codec("unexpected end of input".to_string()));
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    pub fn get_u8(&mut self) -> CoreResult<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn get_u32(&mut self) -> CoreResult<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    pub fn get_u64(&mut self) -> CoreResult<u64> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
    pub fn get_bool(&mut self) -> CoreResult<bool> {
        match self.get_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(CoreError::Codec("invalid bool byte".to_string())),
        }
    }
    pub fn get_bytes(&mut self) -> CoreResult<&'a [u8]> {
        let len = self.get_u32()?;
        if len > MAX_BYTES {
            return Err(CoreError::Codec("byte blob exceeds cap".to_string()));
        }
        self.take(len as usize)
    }
    pub fn get_str(&mut self) -> CoreResult<String> {
        let b = self.get_bytes()?;
        if b.len() as u32 > MAX_STR {
            return Err(CoreError::Codec("string exceeds cap".to_string()));
        }
        String::from_utf8(b.to_vec())
            .map_err(|_| CoreError::Codec("invalid utf-8".to_string()))
    }
    pub fn get_count(&mut self) -> CoreResult<usize> {
        let n = self.get_u32()?;
        if n > MAX_COUNT {
            return Err(CoreError::Codec("count exceeds cap".to_string()));
        }
        Ok(n as usize)
    }
    pub fn at_end(&self) -> bool {
        self.pos == self.data.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let mut w = BufWriter::new();
        w.put_u8(7);
        w.put_u32(0xdead_beef);
        w.put_u64(u64::MAX);
        w.put_bool(true);
        w.put_str("héllo 世界");
        w.put_bytes(&[1, 2, 3]);
        let bytes = w.into_vec();

        let mut r = BufReader::new(&bytes);
        assert_eq!(r.get_u8().unwrap(), 7);
        assert_eq!(r.get_u32().unwrap(), 0xdead_beef);
        assert_eq!(r.get_u64().unwrap(), u64::MAX);
        assert!(r.get_bool().unwrap());
        assert_eq!(r.get_str().unwrap(), "héllo 世界");
        assert_eq!(r.get_bytes().unwrap(), &[1, 2, 3]);
        assert!(r.at_end());
    }

    #[test]
    fn truncated_input_is_error_not_panic() {
        let mut w = BufWriter::new();
        w.put_str("hello");
        let bytes = w.into_vec();
        for cut in 0..bytes.len() {
            let mut r = BufReader::new(&bytes[..cut]);
            assert!(r.get_str().is_err());
        }
    }

    #[test]
    fn oversized_count_rejected() {
        let mut w = BufWriter::new();
        w.put_u32(u32::MAX);
        let bytes = w.into_vec();
        let mut r = BufReader::new(&bytes);
        assert!(r.get_count().is_err());
    }
}
