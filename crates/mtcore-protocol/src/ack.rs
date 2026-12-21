pub const MAX_PENDING_ACKS: usize = 8192;

#[derive(Debug)]
pub struct AckQueue {
    pending: Vec<i64>,
    limit: usize,
}

impl Default for AckQueue {
    fn default() -> Self {
        Self::new(MAX_PENDING_ACKS)
    }
}

impl AckQueue {
    pub fn new(limit: usize) -> Self {
        Self {
            pending: Vec::new(),
            limit: limit.max(1),
        }
    }

    pub fn acknowledge(&mut self, msg_id: i64) -> bool {
        if self.pending.len() >= self.limit || self.pending.contains(&msg_id) {
            return false;
        }
        self.pending.push(msg_id);
        true
    }

    pub fn take_all(&mut self) -> Vec<i64> {
        std::mem::take(&mut self.pending)
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    pub fn limit(&self) -> usize {
        self.limit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deduplicates_and_bounds_pending_acks() {
        let mut queue = AckQueue::new(2);
        assert!(queue.acknowledge(1));
        assert!(!queue.acknowledge(1));
        assert!(queue.acknowledge(2));
        assert!(!queue.acknowledge(3));
        assert_eq!(queue.len(), 2);
        assert_eq!(queue.take_all(), vec![1, 2]);
        assert!(queue.is_empty());
        assert!(queue.acknowledge(4));
        assert_eq!(AckQueue::new(0).limit(), 1);
    }
}
