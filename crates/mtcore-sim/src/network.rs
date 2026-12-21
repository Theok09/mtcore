use crate::scenario::{SimError, SimItem};
use mtcore_buffer::LimitedBuffer;
use mtcore_framing::{Decode, Decoder, Item};
use mtcore_types::MemoryBudget;

pub struct Ingest {
    decoder: Decoder,
    buffer: LimitedBuffer,
}

impl Ingest {
    pub fn new(
        transport: mtcore_framing::Transport,
        limits: mtcore_types::ResourceLimits,
        budget: Option<&MemoryBudget>,
    ) -> Self {
        Self {
            decoder: Decoder::new(transport, limits.max_frame_bytes),
            buffer: match budget {
                Some(budget) => LimitedBuffer::with_budget(limits.max_buffer_bytes, budget),
                None => LimitedBuffer::new(limits.max_buffer_bytes),
            },
        }
    }

    pub fn push(&mut self, data: &[u8]) -> Result<Vec<SimItem>, SimError> {
        self.buffer.extend(data).map_err(SimError::Buffer)?;
        let mut items = Vec::new();
        loop {
            match self.decoder.decode(self.buffer.as_slice()) {
                Ok(Decode::Incomplete) => break,
                Ok(Decode::Item { consumed, item }) => {
                    items.push(match item {
                        Item::Frame(frame) => SimItem::Frame(frame.to_vec()),
                        Item::QuickAck(token) => SimItem::QuickAck(token),
                        Item::TransportError(code) => SimItem::TransportError(code),
                    });
                    self.buffer.consume(consumed).map_err(SimError::Buffer)?;
                }
                Err(error) => return Err(SimError::Frame(error)),
            }
        }
        Ok(items)
    }

    pub fn remaining(&self) -> &[u8] {
        self.buffer.as_slice()
    }
}
