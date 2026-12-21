use crate::scenario::{Scheduled, ScheduledKind, SimError};
use std::collections::BTreeMap;

#[derive(Debug, Default)]
pub struct VirtualClock {
    queue: BTreeMap<(u64, u64), Scheduled>,
    seq: u64,
}

impl VirtualClock {
    pub fn schedule(
        &mut self,
        max_queue: usize,
        at_ms: u64,
        kind: ScheduledKind,
    ) -> Result<(), SimError> {
        if self.queue.len() >= max_queue {
            return Err(SimError::QueueFull);
        }
        let key = (at_ms, self.seq);
        self.seq = self.seq.checked_add(1).ok_or(SimError::StepLimitExceeded)?;
        self.queue.insert(key, Scheduled { kind });
        Ok(())
    }

    pub fn pop(&mut self) -> Option<(u64, ScheduledKind)> {
        self.queue
            .pop_first()
            .map(|((at_ms, _), item)| (at_ms, item.kind))
    }

    pub fn cancel_timer(&mut self, id: u64) {
        let key = self
            .queue
            .iter()
            .find(|(_, scheduled)| matches!(scheduled.kind, ScheduledKind::Timer(tid) if tid == id))
            .map(|(key, _)| *key);
        if let Some(key) = key {
            self.queue.remove(&key);
        }
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}
