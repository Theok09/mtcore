#![forbid(unsafe_code)]

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Abridged,
    Intermediate,
    PaddedIntermediate,
    Full,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    InvalidLength,
    LimitExceeded,
    InvalidChecksum,
    InvalidSequence,
    AllocationFailed,
    UnsupportedQuickAck,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Item<'a> {
    Frame(&'a [u8]),
    QuickAck(u32),
    TransportError(i32),
}
#[derive(Debug, PartialEq, Eq)]
pub enum Decode<'a> {
    Incomplete,
    Item { consumed: usize, item: Item<'a> },
}
#[derive(Debug)]
pub struct Decoder {
    transport: Transport,
    max_frame: usize,
    sequence: u32,
}
impl Decoder {
    pub fn new(transport: Transport, max_frame: usize) -> Self {
        Self {
            transport,
            max_frame,
            sequence: 0,
        }
    }
    pub fn decode<'a>(&mut self, input: &'a [u8]) -> Result<Decode<'a>, FrameError> {
        let (header, len): (usize, usize) = match self.transport {
            Transport::Abridged => {
                let Some(&b) = input.first() else {
                    return Ok(Decode::Incomplete);
                };
                if b & 0x80 != 0 {
                    if input.len() < 4 {
                        return Ok(Decode::Incomplete);
                    }
                    return Ok(Decode::Item {
                        consumed: 4,
                        item: Item::QuickAck(u32::from_be_bytes([
                            input[0], input[1], input[2], input[3],
                        ])),
                    });
                }
                if b == 0x7f {
                    if input.len() < 4 {
                        return Ok(Decode::Incomplete);
                    }
                    let units = usize::from(input[1])
                        | usize::from(input[2]) << 8
                        | usize::from(input[3]) << 16;
                    if units < 127 {
                        return Err(FrameError::InvalidLength);
                    }
                    (4, units.checked_mul(4).ok_or(FrameError::InvalidLength)?)
                } else {
                    (1, usize::from(b) * 4)
                }
            }
            _ => {
                if input.len() < 4 {
                    return Ok(Decode::Incomplete);
                }
                let n = u32::from_le_bytes([input[0], input[1], input[2], input[3]]);
                if self.transport == Transport::Intermediate && n & 0x80000000 != 0 {
                    return Ok(Decode::Item {
                        consumed: 4,
                        item: Item::QuickAck(n),
                    });
                }
                if self.transport == Transport::PaddedIntermediate && n & 0x80000000 != 0 {
                    return Err(FrameError::InvalidLength);
                }
                (
                    4,
                    usize::try_from(n).map_err(|_| FrameError::InvalidLength)?,
                )
            }
        };
        let (total, payload_start, payload_end) = if self.transport == Transport::Full {
            if len < 12 {
                return Err(FrameError::InvalidLength);
            }
            (len, 8, len - 4)
        } else {
            (
                header.checked_add(len).ok_or(FrameError::InvalidLength)?,
                header,
                header.checked_add(len).ok_or(FrameError::InvalidLength)?,
            )
        };
        let payload_len = payload_end
            .checked_sub(payload_start)
            .ok_or(FrameError::InvalidLength)?;
        if payload_len > self.max_frame {
            return Err(FrameError::LimitExceeded);
        }
        if self.transport != Transport::PaddedIntermediate && payload_len % 4 != 0 {
            return Err(FrameError::InvalidLength);
        }
        if input.len() < total {
            return Ok(Decode::Incomplete);
        }
        if self.transport == Transport::Full {
            let seq = u32::from_le_bytes(
                input[4..8]
                    .try_into()
                    .map_err(|_| FrameError::InvalidLength)?,
            );
            if seq != self.sequence {
                return Err(FrameError::InvalidSequence);
            }
            let crc = u32::from_le_bytes(
                input[total - 4..total]
                    .try_into()
                    .map_err(|_| FrameError::InvalidLength)?,
            );
            if crc32(&input[..total - 4]) != crc {
                return Err(FrameError::InvalidChecksum);
            }
            self.sequence = self.sequence.wrapping_add(1);
        }
        if self.transport == Transport::PaddedIntermediate
            && (8..=16).contains(&payload_len)
            && input[payload_start..payload_start + 4] == [255; 4]
        {
            return Ok(Decode::Item {
                consumed: total,
                item: Item::QuickAck(u32::from_le_bytes(
                    input[payload_start + 4..payload_start + 8]
                        .try_into()
                        .map_err(|_| FrameError::InvalidLength)?,
                )),
            });
        }
        if (self.transport != Transport::PaddedIntermediate && payload_len == 4)
            || (self.transport == Transport::PaddedIntermediate && (4..=19).contains(&payload_len))
        {
            let code = i32::from_le_bytes(
                input[payload_start..payload_start + 4]
                    .try_into()
                    .map_err(|_| FrameError::InvalidLength)?,
            );
            if code < 0 && (self.transport != Transport::PaddedIntermediate || code != -1) {
                return Ok(Decode::Item {
                    consumed: total,
                    item: Item::TransportError(code),
                });
            }
        }
        Ok(Decode::Item {
            consumed: total,
            item: Item::Frame(&input[payload_start..payload_end]),
        })
    }
}
pub fn client_preamble(t: Transport) -> &'static [u8] {
    match t {
        Transport::Abridged => &[0xef],
        Transport::Intermediate => &[0xee; 4],
        Transport::PaddedIntermediate => &[0xdd; 4],
        Transport::Full => &[],
    }
}
#[derive(Debug)]
pub struct Encoder {
    transport: Transport,
    max_frame: usize,
    sequence: u32,
}
#[derive(Debug)]
pub struct BudgetedFrame {
    bytes: Vec<u8>,
    reservation: mtcore_types::Reservation,
}
impl BudgetedFrame {
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
    pub fn charged_bytes(&self) -> usize {
        self.reservation.len()
    }
    pub fn into_vec(self) -> Vec<u8> {
        self.bytes
    }
}
impl Encoder {
    pub fn new(transport: Transport, max_frame: usize) -> Self {
        Self {
            transport,
            max_frame,
            sequence: 0,
        }
    }
    pub fn encode(&mut self, payload: &[u8], padding: &[u8]) -> Result<Vec<u8>, FrameError> {
        self.encode_with_quick_ack(payload, padding, false)
    }
    pub fn encode_budgeted(
        &mut self,
        payload: &[u8],
        padding: &[u8],
        request_quick_ack: bool,
        budget: &mtcore_types::MemoryBudget,
    ) -> Result<BudgetedFrame, FrameError> {
        let body = payload
            .len()
            .checked_add(padding.len())
            .ok_or(FrameError::LimitExceeded)?;
        let overhead = match self.transport {
            Transport::Abridged if payload.len() / 4 < 127 => 1usize,
            Transport::Abridged | Transport::Intermediate | Transport::PaddedIntermediate => 4,
            Transport::Full => 12,
        };
        let total = body
            .checked_add(overhead)
            .ok_or(FrameError::LimitExceeded)?;
        let mut reservation = budget.reservation();
        reservation
            .try_grow(total)
            .map_err(|_| FrameError::LimitExceeded)?;
        let bytes = self.encode_with_quick_ack(payload, padding, request_quick_ack)?;
        Ok(BudgetedFrame { bytes, reservation })
    }
    pub fn encode_with_quick_ack(
        &mut self,
        payload: &[u8],
        padding: &[u8],
        request_quick_ack: bool,
    ) -> Result<Vec<u8>, FrameError> {
        if request_quick_ack && self.transport == Transport::Full {
            return Err(FrameError::UnsupportedQuickAck);
        }
        if payload.len() > self.max_frame {
            return Err(FrameError::LimitExceeded);
        }
        if payload.len() % 4 != 0 {
            return Err(FrameError::InvalidLength);
        }
        if (self.transport != Transport::PaddedIntermediate && !padding.is_empty())
            || padding.len() > 15
        {
            return Err(FrameError::InvalidLength);
        }
        let body = payload
            .len()
            .checked_add(padding.len())
            .ok_or(FrameError::LimitExceeded)?;
        if body > self.max_frame {
            return Err(FrameError::LimitExceeded);
        }
        match self.transport {
            Transport::Abridged if payload.len() / 4 > 0xff_ffff => {
                return Err(FrameError::LimitExceeded);
            }
            Transport::Intermediate | Transport::PaddedIntermediate if body >= 0x8000_0000 => {
                return Err(FrameError::LimitExceeded);
            }
            Transport::Full if body > u32::MAX as usize - 12 => {
                return Err(FrameError::LimitExceeded);
            }
            _ => {}
        }
        let header_len: usize = match self.transport {
            Transport::Abridged if payload.len() / 4 < 127 => 1,
            Transport::Abridged => 4,
            Transport::Intermediate | Transport::PaddedIntermediate => 4,
            Transport::Full => 8,
        };
        let trailer_len: usize = if self.transport == Transport::Full {
            4
        } else {
            0
        };
        let total = header_len
            .checked_add(body)
            .and_then(|n| n.checked_add(trailer_len))
            .ok_or(FrameError::LimitExceeded)?;
        let mut out = Vec::new();
        out.try_reserve_exact(total)
            .map_err(|_| FrameError::AllocationFailed)?;
        match self.transport {
            Transport::Abridged => {
                let n = payload.len() / 4;
                if header_len == 1 {
                    out.push(n as u8 | if request_quick_ack { 0x80 } else { 0 });
                } else {
                    out.extend_from_slice(&[
                        if request_quick_ack { 0xff } else { 0x7f },
                        n as u8,
                        (n >> 8) as u8,
                        (n >> 16) as u8,
                    ]);
                }
            }
            Transport::Intermediate | Transport::PaddedIntermediate => {
                let n = u32::try_from(body).map_err(|_| FrameError::LimitExceeded)?;
                let n = n | if request_quick_ack { 0x8000_0000 } else { 0 };
                out.extend_from_slice(&n.to_le_bytes());
            }
            Transport::Full => {
                let n = u32::try_from(total).map_err(|_| FrameError::LimitExceeded)?;
                out.extend_from_slice(&n.to_le_bytes());
                out.extend_from_slice(&self.sequence.to_le_bytes());
            }
        }
        out.extend_from_slice(payload);
        out.extend_from_slice(padding);
        if self.transport == Transport::Full {
            let crc = crc32(&out);
            out.extend_from_slice(&crc.to_le_bytes());
            self.sequence = self.sequence.wrapping_add(1);
        }
        Ok(out)
    }
}
const CRC32_TABLES: [[u32; 256]; 8] = {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
            bit += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }
    let mut table = 1usize;
    while table < 8 {
        let mut i = 0usize;
        while i < 256 {
            let prev = tables[table - 1][i];
            tables[table][i] = (prev >> 8) ^ tables[0][(prev & 0xff) as usize];
            i += 1;
        }
        table += 1;
    }
    tables
};
fn crc32(input: &[u8]) -> u32 {
    let mut crc = !0u32;
    let mut chunks = input.chunks_exact(8);
    for chunk in &mut chunks {
        let lo = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) ^ crc;
        let hi = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        crc = CRC32_TABLES[7][(lo & 0xff) as usize]
            ^ CRC32_TABLES[6][((lo >> 8) & 0xff) as usize]
            ^ CRC32_TABLES[5][((lo >> 16) & 0xff) as usize]
            ^ CRC32_TABLES[4][((lo >> 24) & 0xff) as usize]
            ^ CRC32_TABLES[3][(hi & 0xff) as usize]
            ^ CRC32_TABLES[2][((hi >> 8) & 0xff) as usize]
            ^ CRC32_TABLES[1][((hi >> 16) & 0xff) as usize]
            ^ CRC32_TABLES[0][((hi >> 24) & 0xff) as usize];
    }
    for &byte in chunks.remainder() {
        crc = (crc >> 8) ^ CRC32_TABLES[0][((crc ^ u32::from(byte)) & 0xff) as usize];
    }
    !crc
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fragmented_roundtrips() {
        for t in [
            Transport::Abridged,
            Transport::Intermediate,
            Transport::PaddedIntermediate,
            Transport::Full,
        ] {
            let mut e = Encoder::new(t, 1024);
            let pad = if t == Transport::PaddedIntermediate {
                &b"abc"[..]
            } else {
                &[]
            };
            let bytes = e.encode(b"12345678", pad).unwrap();
            let mut d = Decoder::new(t, 1024);
            for i in 0..bytes.len() {
                assert_eq!(d.decode(&bytes[..i]).unwrap(), Decode::Incomplete);
            }
            let mut expected = b"12345678".to_vec();
            expected.extend_from_slice(pad);
            assert_eq!(
                d.decode(&bytes).unwrap(),
                Decode::Item {
                    consumed: bytes.len(),
                    item: Item::Frame(&expected)
                }
            );
        }
    }
    #[test]
    fn full_crc_and_sequence() {
        let mut e = Encoder::new(Transport::Full, 100);
        let mut frame = e.encode(b"abcd", &[]).unwrap();
        frame[8] ^= 1;
        let mut d = Decoder::new(Transport::Full, 100);
        assert_eq!(d.decode(&frame), Err(FrameError::InvalidChecksum));
        frame[8] ^= 1;
        assert!(d.decode(&frame).is_ok());
        assert_eq!(d.decode(&frame), Err(FrameError::InvalidSequence));
    }
    #[test]
    fn abridged_boundary() {
        let mut e = Encoder::new(Transport::Abridged, 1000);
        assert_eq!(e.encode(&[0; 504], &[]).unwrap()[0], 126);
        assert_eq!(&e.encode(&[0; 508], &[]).unwrap()[..4], &[127, 127, 0, 0]);
    }
    #[test]
    fn crc32_standard_check_value() {
        fn reference(input: &[u8]) -> u32 {
            let mut crc = !0u32;
            for &byte in input {
                crc ^= u32::from(byte);
                for _ in 0..8 {
                    crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
                }
            }
            !crc
        }
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(b""), 0);
        let mut x = 0x9e37_79b9u32;
        let data: Vec<u8> = (0..512)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect();
        for len in 0..=data.len() {
            assert_eq!(crc32(&data[..len]), reference(&data[..len]));
        }
    }
}
