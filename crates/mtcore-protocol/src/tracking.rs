use std::collections::VecDeque;

pub const DEFAULT_TRACKED_MESSAGES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageLifecycle {
    Sent,
    Acknowledged,
    Answered,
    Expired,
}

#[derive(Debug)]
pub struct MessageTracker {
    entries: VecDeque<(i64, MessageLifecycle)>,
    limit: usize,
}

impl Default for MessageTracker {
    fn default() -> Self {
        Self::new(DEFAULT_TRACKED_MESSAGES)
    }
}

impl MessageTracker {
    pub fn new(limit: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            limit: limit.max(1),
        }
    }

    pub fn track(&mut self, msg_id: i64) {
        if self.state(msg_id).is_some() {
            return;
        }
        while self.entries.len() >= self.limit {
            self.entries.pop_front();
        }
        self.entries.push_back((msg_id, MessageLifecycle::Sent));
    }

    fn set(&mut self, msg_id: i64, state: MessageLifecycle) -> bool {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|(tracked, _)| *tracked == msg_id)
        {
            entry.1 = state;
            return true;
        }
        false
    }

    pub fn acknowledge(&mut self, msg_ids: &[i64]) {
        for msg_id in msg_ids {
            if let Some(MessageLifecycle::Sent) = self.state(*msg_id) {
                self.set(*msg_id, MessageLifecycle::Acknowledged);
            }
        }
    }

    pub fn answer(&mut self, msg_id: i64) {
        self.set(msg_id, MessageLifecycle::Answered);
    }

    pub fn expire(&mut self, msg_id: i64) {
        if let Some(state) = self.state(msg_id)
            && state != MessageLifecycle::Answered
        {
            self.set(msg_id, MessageLifecycle::Expired);
        }
    }

    pub fn state(&self, msg_id: i64) -> Option<MessageLifecycle> {
        self.entries
            .iter()
            .find(|(tracked, _)| *tracked == msg_id)
            .map(|(_, state)| *state)
    }

    pub fn pending(&self) -> impl Iterator<Item = i64> + '_ {
        self.entries
            .iter()
            .filter(|(_, state)| *state != MessageLifecycle::Answered)
            .map(|(msg_id, _)| *msg_id)
    }

    pub fn expired(&self) -> Vec<i64> {
        self.entries
            .iter()
            .filter(|(_, state)| *state == MessageLifecycle::Expired)
            .map(|(msg_id, _)| *msg_id)
            .collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn limit(&self) -> usize {
        self.limit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_the_message_lifecycle() {
        let mut tracker = MessageTracker::new(4);
        tracker.track(100);
        assert_eq!(tracker.state(100), Some(MessageLifecycle::Sent));
        tracker.acknowledge(&[100]);
        assert_eq!(tracker.state(100), Some(MessageLifecycle::Acknowledged));
        tracker.acknowledge(&[100]);
        assert_eq!(tracker.state(100), Some(MessageLifecycle::Acknowledged));
        tracker.answer(100);
        assert_eq!(tracker.state(100), Some(MessageLifecycle::Answered));
        tracker.expire(100);
        assert_eq!(tracker.state(100), Some(MessageLifecycle::Answered));
        tracker.track(104);
        tracker.expire(104);
        assert_eq!(tracker.expired(), vec![104]);
        assert_eq!(tracker.pending().collect::<Vec<_>>(), vec![104]);
        assert!(tracker.state(999).is_none());
    }

    #[test]
    fn bounds_the_tracked_set() {
        let mut tracker = MessageTracker::new(2);
        tracker.track(1);
        tracker.track(2);
        tracker.track(3);
        assert_eq!(tracker.len(), 2);
        assert!(tracker.state(1).is_none());
        assert_eq!(tracker.state(3), Some(MessageLifecycle::Sent));
        assert_eq!(MessageTracker::new(0).limit(), 1);
    }
}
