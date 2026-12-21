#![forbid(unsafe_code)]

#[derive(Debug)]
pub struct LimitedBuffer {
    bytes: Vec<u8>,
    start: usize,
    limit: usize,
    reservation: Option<mtcore_types::Reservation>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BufferError {
    LimitExceeded,
    AllocationFailed,
}
impl LimitedBuffer {
    pub fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            start: 0,
            limit,
            reservation: None,
        }
    }
    pub fn with_budget(limit: usize, budget: &mtcore_types::MemoryBudget) -> Self {
        Self {
            bytes: Vec::new(),
            start: 0,
            limit,
            reservation: Some(budget.reservation()),
        }
    }
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[self.start..]
    }
    pub fn len(&self) -> usize {
        self.bytes.len() - self.start
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn compact(&mut self) {
        if self.start > 0 {
            self.bytes.drain(..self.start);
            self.start = 0;
        }
    }
    pub fn extend(&mut self, data: &[u8]) -> Result<(), BufferError> {
        let len = self
            .len()
            .checked_add(data.len())
            .ok_or(BufferError::LimitExceeded)?;
        if len > self.limit {
            return Err(BufferError::LimitExceeded);
        }
        if let Some(reservation) = &mut self.reservation {
            reservation
                .try_grow(data.len())
                .map_err(|_| BufferError::LimitExceeded)?;
        }
        if self.start > 0
            && self.start >= self.len()
            && self.bytes.capacity() - self.bytes.len() < data.len()
        {
            self.compact();
        }
        if self.bytes.try_reserve(data.len()).is_err() {
            if let Some(reservation) = &mut self.reservation {
                let _ = reservation.shrink(data.len());
            }
            return Err(BufferError::AllocationFailed);
        }
        self.bytes.extend_from_slice(data);
        Ok(())
    }
    pub fn consume(&mut self, count: usize) -> Result<(), BufferError> {
        if count > self.len() {
            return Err(BufferError::LimitExceeded);
        }
        if let Some(reservation) = &mut self.reservation {
            let _ = reservation.shrink(count);
        }
        self.start += count;
        if self.start == self.bytes.len() {
            self.bytes.clear();
            self.start = 0;
        } else if self.start >= 4096 && self.start >= self.bytes.len() / 2 {
            self.compact();
        }
        Ok(())
    }
    pub fn clear(&mut self) {
        if let Some(reservation) = &mut self.reservation {
            let _ = reservation.shrink(reservation.len());
        }
        self.bytes.clear();
        self.start = 0;
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_and_transactional() {
        let mut b = LimitedBuffer::new(3);
        b.extend(b"abc").unwrap();
        assert_eq!(b.extend(b"d"), Err(BufferError::LimitExceeded));
        assert_eq!(b.as_slice(), b"abc");
        b.consume(2).unwrap();
        b.extend(b"xy").unwrap();
        assert_eq!(b.as_slice(), b"cxy");
    }
    #[test]
    fn zero_limit_and_clear() {
        let mut b = LimitedBuffer::new(0);
        assert!(b.is_empty());
        assert_eq!(b.extend(b"a"), Err(BufferError::LimitExceeded));
        assert_eq!(b.consume(1), Err(BufferError::LimitExceeded));
        b.clear();
        assert_eq!(b.len(), 0);
        let mut b = LimitedBuffer::new(4);
        b.extend(b"abcd").unwrap();
        b.consume(4).unwrap();
        assert!(b.is_empty());
        b.extend(b"xy").unwrap();
        assert_eq!(b.as_slice(), b"xy");
    }
    #[test]
    fn consume_errors_do_not_mutate() {
        let mut b = LimitedBuffer::new(8);
        b.extend(b"abc").unwrap();
        assert_eq!(b.consume(4), Err(BufferError::LimitExceeded));
        assert_eq!(b.as_slice(), b"abc");
        assert_eq!(b.len(), 3);
    }
    #[test]
    fn head_offset_streaming_preserves_contents() {
        let mut b = LimitedBuffer::new(10000);
        let mut expected = Vec::new();
        let mut next = 0u8;
        for _ in 0..200 {
            let chunk: Vec<u8> = (0..37).map(|_| next).collect();
            next = next.wrapping_add(1);
            b.extend(&chunk).unwrap();
            expected.extend_from_slice(&chunk);
            let take = 23;
            b.consume(take).unwrap();
            expected.drain(..take);
            assert_eq!(b.as_slice(), expected.as_slice());
            assert_eq!(b.len(), expected.len());
        }
        b.consume(expected.len()).unwrap();
        assert!(b.is_empty());
        b.extend(b"tail").unwrap();
        assert_eq!(b.as_slice(), b"tail");
    }
    #[test]
    fn small_consumes_do_not_compact_full_buffer_on_every_append() {
        let mut b = LimitedBuffer::new(65_536);
        b.extend(&vec![1; 65_536]).unwrap();
        b.consume(1).unwrap();
        b.extend(&[2]).unwrap();
        assert_eq!(b.start, 1);
        assert_eq!(b.len(), 65_536);
        assert_eq!(b.as_slice()[65_535], 2);
        for value in 0..100_000usize {
            b.consume(1).unwrap();
            b.extend(&[(value % 251) as u8]).unwrap();
            assert_eq!(b.len(), 65_536);
        }
        for (index, &byte) in b.as_slice().iter().enumerate() {
            assert_eq!(byte, ((100_000 - 65_536 + index) % 251) as u8);
        }
    }
}
