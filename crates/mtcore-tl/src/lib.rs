#![forbid(unsafe_code)]

pub const VECTOR_CONSTRUCTOR: u32 = 0x1cb5c415;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    Incomplete,
    Invalid,
    LimitExceeded,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodeError {
    LimitExceeded,
    AllocationFailed,
}
pub trait TlEncode {
    fn encode(&self, writer: &mut TlWriter) -> Result<(), EncodeError>;
}
pub trait TlDecode<'a>: Sized {
    fn decode(reader: &mut TlReader<'a>) -> Result<Self, DecodeError>;
}

#[derive(Debug)]
pub struct TlReader<'a> {
    input: &'a [u8],
    pos: usize,
    max_bytes: usize,
    max_items: usize,
}
impl<'a> TlReader<'a> {
    pub fn new(input: &'a [u8], max_bytes: usize, max_items: usize) -> Self {
        Self {
            input,
            pos: 0,
            max_bytes,
            max_items,
        }
    }
    pub fn position(&self) -> usize {
        self.pos
    }
    pub fn remaining(&self) -> usize {
        self.input.len() - self.pos
    }
    pub fn read_u32(&mut self) -> Result<u32, DecodeError> {
        let end = self.pos.checked_add(4).ok_or(DecodeError::LimitExceeded)?;
        let bytes = self
            .input
            .get(self.pos..end)
            .ok_or(DecodeError::Incomplete)?;
        self.pos = end;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }
    pub fn read_i32(&mut self) -> Result<i32, DecodeError> {
        Ok(self.read_u32()? as i32)
    }
    pub fn read_i64(&mut self) -> Result<i64, DecodeError> {
        let end = self.pos.checked_add(8).ok_or(DecodeError::LimitExceeded)?;
        let b = self
            .input
            .get(self.pos..end)
            .ok_or(DecodeError::Incomplete)?;
        self.pos = end;
        Ok(i64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
    pub fn read_f64(&mut self) -> Result<f64, DecodeError> {
        Ok(f64::from_bits(self.read_i64()? as u64))
    }
    pub fn read_bytes(&mut self) -> Result<&'a [u8], DecodeError> {
        let start = self.pos;
        let first = *self.input.get(start).ok_or(DecodeError::Incomplete)?;
        let (header, len) = match first {
            0..=253 => (1, usize::from(first)),
            254 => {
                let h = self
                    .input
                    .get(start..start.checked_add(4).ok_or(DecodeError::LimitExceeded)?)
                    .ok_or(DecodeError::Incomplete)?;
                let len = usize::from(h[1]) | (usize::from(h[2]) << 8) | (usize::from(h[3]) << 16);
                if len < 254 {
                    return Err(DecodeError::Invalid);
                }
                (4, len)
            }
            _ => return Err(DecodeError::Invalid),
        };
        if len > self.max_bytes {
            return Err(DecodeError::LimitExceeded);
        }
        let payload = start
            .checked_add(header)
            .ok_or(DecodeError::LimitExceeded)?;
        let end = payload.checked_add(len).ok_or(DecodeError::LimitExceeded)?;
        let pad = (4 - ((header + len) % 4)) % 4;
        let next = end.checked_add(pad).ok_or(DecodeError::LimitExceeded)?;
        let data = self
            .input
            .get(payload..end)
            .ok_or(DecodeError::Incomplete)?;
        let padding = self.input.get(end..next).ok_or(DecodeError::Incomplete)?;
        if padding.iter().any(|b| *b != 0) {
            return Err(DecodeError::Invalid);
        }
        self.pos = next;
        Ok(data)
    }
    pub fn read_raw(&mut self, length: usize) -> Result<&'a [u8], DecodeError> {
        let end = self
            .pos
            .checked_add(length)
            .ok_or(DecodeError::LimitExceeded)?;
        let bytes = self
            .input
            .get(self.pos..end)
            .ok_or(DecodeError::Incomplete)?;
        self.pos = end;
        Ok(bytes)
    }
    pub fn read_str(&mut self) -> Result<&'a str, DecodeError> {
        let start = self.pos;
        let result = self
            .read_bytes()
            .and_then(|b| std::str::from_utf8(b).map_err(|_| DecodeError::Invalid));
        if result.is_err() {
            self.pos = start;
        }
        result
    }
    pub fn read_vector_len(&mut self, boxed: bool) -> Result<usize, DecodeError> {
        let start = self.pos;
        let result = (|| {
            if boxed && self.read_u32()? != VECTOR_CONSTRUCTOR {
                return Err(DecodeError::Invalid);
            }
            let raw = self.read_u32()?;
            if raw > i32::MAX as u32 {
                return Err(DecodeError::Invalid);
            }
            let len = raw as usize;
            if len > self.max_items {
                return Err(DecodeError::LimitExceeded);
            }
            Ok(len)
        })();
        if result.is_err() {
            self.pos = start;
        }
        result
    }
}
#[derive(Debug)]
pub struct TlWriter {
    data: Vec<u8>,
    limit: usize,
    reservation: Option<mtcore_types::Reservation>,
}
impl TlWriter {
    pub fn new(limit: usize) -> Self {
        Self {
            data: Vec::new(),
            limit,
            reservation: None,
        }
    }
    pub fn with_budget(limit: usize, budget: &mtcore_types::MemoryBudget) -> Self {
        Self {
            data: Vec::new(),
            limit,
            reservation: Some(budget.reservation()),
        }
    }
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }
    pub fn into_vec(self) -> Vec<u8> {
        self.data
    }
    fn reserve(&mut self, n: usize) -> Result<(), EncodeError> {
        if self
            .data
            .len()
            .checked_add(n)
            .ok_or(EncodeError::LimitExceeded)?
            > self.limit
        {
            return Err(EncodeError::LimitExceeded);
        }
        if let Some(reservation) = &mut self.reservation {
            reservation
                .try_grow(n)
                .map_err(|_| EncodeError::LimitExceeded)?;
        }
        if self.data.try_reserve(n).is_err() {
            if let Some(reservation) = &mut self.reservation {
                let _ = reservation.shrink(n);
            }
            return Err(EncodeError::AllocationFailed);
        }
        Ok(())
    }
    pub fn write_u32(&mut self, value: u32) -> Result<(), EncodeError> {
        self.reserve(4)?;
        self.data.extend_from_slice(&value.to_le_bytes());
        Ok(())
    }
    pub fn write_i32(&mut self, value: i32) -> Result<(), EncodeError> {
        self.write_u32(value as u32)
    }
    pub fn write_i64(&mut self, value: i64) -> Result<(), EncodeError> {
        self.reserve(8)?;
        self.data.extend_from_slice(&value.to_le_bytes());
        Ok(())
    }
    pub fn write_f64(&mut self, value: f64) -> Result<(), EncodeError> {
        self.write_i64(value.to_bits() as i64)
    }
    pub fn write_str(&mut self, value: &str) -> Result<(), EncodeError> {
        self.write_bytes(value.as_bytes())
    }
    pub fn write_raw(&mut self, value: &[u8]) -> Result<(), EncodeError> {
        self.reserve(value.len())?;
        self.data.extend_from_slice(value);
        Ok(())
    }
    pub fn write_bytes(&mut self, value: &[u8]) -> Result<(), EncodeError> {
        let len = value.len();
        if len > 0xff_ffff {
            return Err(EncodeError::LimitExceeded);
        }
        let header = if len < 254 { 1 } else { 4 };
        let pad = (4 - ((header + len) % 4)) % 4;
        self.reserve(header + len + pad)?;
        if header == 1 {
            self.data.push(len as u8);
        } else {
            self.data
                .extend_from_slice(&[254, len as u8, (len >> 8) as u8, (len >> 16) as u8]);
        }
        self.data.extend_from_slice(value);
        const ZERO_PAD: [u8; 3] = [0; 3];
        self.data.extend_from_slice(&ZERO_PAD[..pad]);
        Ok(())
    }
    pub fn write_vector_len(&mut self, len: usize, boxed: bool) -> Result<(), EncodeError> {
        if len > i32::MAX as usize {
            return Err(EncodeError::LimitExceeded);
        }
        self.reserve(if boxed { 8 } else { 4 })?;
        if boxed {
            self.data
                .extend_from_slice(&VECTOR_CONSTRUCTOR.to_le_bytes());
        }
        self.data.extend_from_slice(&(len as u32).to_le_bytes());
        Ok(())
    }
}
impl TlEncode for i32 {
    fn encode(&self, writer: &mut TlWriter) -> Result<(), EncodeError> {
        writer.write_i32(*self)
    }
}
impl<'a> TlDecode<'a> for i32 {
    fn decode(reader: &mut TlReader<'a>) -> Result<Self, DecodeError> {
        reader.read_i32()
    }
}
impl TlEncode for i64 {
    fn encode(&self, writer: &mut TlWriter) -> Result<(), EncodeError> {
        writer.write_i64(*self)
    }
}
impl<'a> TlDecode<'a> for i64 {
    fn decode(reader: &mut TlReader<'a>) -> Result<Self, DecodeError> {
        reader.read_i64()
    }
}
impl TlEncode for f64 {
    fn encode(&self, writer: &mut TlWriter) -> Result<(), EncodeError> {
        writer.write_f64(*self)
    }
}
impl<'a> TlDecode<'a> for f64 {
    fn decode(reader: &mut TlReader<'a>) -> Result<Self, DecodeError> {
        reader.read_f64()
    }
}
impl TlEncode for str {
    fn encode(&self, writer: &mut TlWriter) -> Result<(), EncodeError> {
        writer.write_str(self)
    }
}
impl<'a> TlDecode<'a> for &'a str {
    fn decode(reader: &mut TlReader<'a>) -> Result<Self, DecodeError> {
        reader.read_str()
    }
}
impl TlEncode for [u8] {
    fn encode(&self, writer: &mut TlWriter) -> Result<(), EncodeError> {
        writer.write_bytes(self)
    }
}
impl<'a> TlDecode<'a> for &'a [u8] {
    fn decode(reader: &mut TlReader<'a>) -> Result<Self, DecodeError> {
        reader.read_bytes()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn vectors_and_lengths() {
        for n in [0, 1, 253, 254, 255] {
            let b = vec![42; n];
            let mut w = TlWriter::new(1024);
            w.write_bytes(&b).unwrap();
            assert_eq!(w.as_slice().len() % 4, 0);
            let mut r = TlReader::new(w.as_slice(), 1024, 10);
            assert_eq!(r.read_bytes().unwrap(), b);
            assert_eq!(r.remaining(), 0);
        }
    }
    #[test]
    fn raw_roundtrip_keeps_fixed_width_values() {
        let mut writer = TlWriter::new(52);
        writer.write_raw(&[0xaa; 16]).unwrap();
        writer.write_u32(0x0c).unwrap();
        writer.write_raw(&[0xbb; 32]).unwrap();
        assert_eq!(writer.as_slice().len(), 52);
        let mut reader = TlReader::new(writer.as_slice(), 1000, 10);
        assert_eq!(reader.read_raw(16).unwrap(), &[0xaa; 16]);
        assert_eq!(reader.read_u32().unwrap(), 0x0c);
        assert_eq!(reader.read_raw(32).unwrap(), &[0xbb; 32]);
        assert_eq!(reader.remaining(), 0);
        assert_eq!(reader.read_raw(1), Err(DecodeError::Incomplete));
        let mut limited = TlWriter::new(4);
        assert_eq!(limited.write_raw(&[1; 5]), Err(EncodeError::LimitExceeded));
        assert!(limited.as_slice().is_empty());
    }
    #[test]
    fn incomplete_does_not_consume() {
        let mut r = TlReader::new(&[254, 1, 0], 1000, 10);
        assert_eq!(r.read_bytes(), Err(DecodeError::Incomplete));
        assert_eq!(r.position(), 0);
    }
    #[test]
    fn malformed_and_vector() {
        let mut r = TlReader::new(&[1, 65, 1, 0], 100, 10);
        assert_eq!(r.read_bytes(), Err(DecodeError::Invalid));
        let mut w = TlWriter::new(8);
        w.write_vector_len(3, true).unwrap();
        assert_eq!(w.as_slice(), &[0x15, 0xc4, 0xb5, 0x1c, 3, 0, 0, 0]);
        assert_eq!(
            TlReader::new(w.as_slice(), 100, 2).read_vector_len(true),
            Err(DecodeError::LimitExceeded)
        );
    }
}
