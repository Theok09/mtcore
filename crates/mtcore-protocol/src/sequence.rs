#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MessageSequence {
    counter: u32,
    seq_no: u32,
    last_msg_id: i64,
}

impl MessageSequence {
    pub fn new(seq_no: u32, last_msg_id: i64) -> Self {
        Self {
            counter: 0,
            seq_no,
            last_msg_id,
        }
    }

    pub fn next_message_id(&mut self, unix_time: i64) -> i64 {
        self.counter = self.counter.wrapping_add(1);
        let candidate = (unix_time << 32).wrapping_add(i64::from(self.counter).wrapping_mul(4));
        let candidate = candidate.max(self.last_msg_id.wrapping_add(4)) & !3;
        self.last_msg_id = candidate;
        candidate
    }

    pub fn sequence_number(&mut self, content_related: bool) -> i32 {
        let base = self.seq_no.wrapping_mul(2);
        if content_related {
            self.seq_no = self.seq_no.wrapping_add(1);
            base.wrapping_add(1) as i32
        } else {
            base as i32
        }
    }

    pub fn adopt_container(&mut self, container_id: i64) {
        self.last_msg_id = self.last_msg_id.max(container_id);
    }

    pub fn last_message_id(&self) -> i64 {
        self.last_msg_id
    }

    pub fn sequence(&self) -> u32 {
        self.seq_no
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_ids_aligned_and_increasing() {
        let mut sequence = MessageSequence::new(0, 0);
        let first = sequence.next_message_id(100);
        let second = sequence.next_message_id(100);
        assert_eq!(first, (100i64 << 32) + 4);
        assert_eq!(second, first + 4);
        assert_eq!(first % 4, 0);
        assert_eq!(sequence.last_message_id(), second);
        let mut behind = MessageSequence::new(0, second + 100);
        let bumped = behind.next_message_id(100);
        assert_eq!(bumped, (second + 100 + 4) & !3);
        assert!(bumped > second);
    }

    #[test]
    fn numbers_content_and_service_messages_differently() {
        let mut sequence = MessageSequence::default();
        assert_eq!(sequence.sequence_number(false), 0);
        assert_eq!(sequence.sequence_number(false), 0);
        assert_eq!(sequence.sequence_number(true), 1);
        assert_eq!(sequence.sequence_number(false), 2);
        assert_eq!(sequence.sequence_number(true), 3);
        assert_eq!(sequence.sequence(), 2);
    }

    #[test]
    fn adopts_container_ids() {
        let mut sequence = MessageSequence::new(0, 40);
        sequence.adopt_container(100);
        assert_eq!(sequence.last_message_id(), 100);
        sequence.adopt_container(60);
        assert_eq!(sequence.last_message_id(), 100);
    }
}
