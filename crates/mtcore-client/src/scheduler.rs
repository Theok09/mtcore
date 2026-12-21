use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryScheduler {
    max_attempts: u32,
    attempts: u32,
    clock_shift: i64,
}

impl RetryScheduler {
    pub fn new(max_attempts: u32) -> Self {
        Self {
            max_attempts: max_attempts.max(1),
            attempts: 0,
            clock_shift: 0,
        }
    }

    pub fn begin_attempt(&mut self) {
        self.attempts = self.attempts.saturating_add(1);
    }

    pub fn attempts(&self) -> u32 {
        self.attempts
    }

    pub fn clock_shift(&self) -> i64 {
        self.clock_shift
    }

    pub fn on_bad_message(&mut self, code: i32) {
        match code {
            16 => self.clock_shift = self.clock_shift.saturating_add(1),
            17 => self.clock_shift = self.clock_shift.saturating_sub(1),
            _ => {}
        }
    }

    pub fn can_retry(&self) -> bool {
        self.attempts < self.max_attempts
    }

    pub fn reset(&mut self) {
        self.attempts = 0;
    }

    pub fn exempt(&mut self) {
        self.attempts = self.attempts.saturating_sub(1);
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FloodWait {
    seconds: i64,
    waits: u32,
    total_seconds: i64,
}

impl FloodWait {
    pub fn on_error(&mut self, seconds: i64) -> bool {
        if seconds <= 0 {
            return false;
        }
        self.seconds = seconds;
        self.waits = self.waits.saturating_add(1);
        self.total_seconds = self.total_seconds.saturating_add(seconds);
        true
    }

    pub fn duration(&self) -> Option<Duration> {
        (self.seconds > 0).then(|| Duration::from_secs(self.seconds as u64))
    }

    pub fn clear(&mut self) {
        self.seconds = 0;
    }

    pub fn waits(&self) -> u32 {
        self.waits
    }

    pub fn total(&self) -> Duration {
        Duration::from_secs(self.total_seconds.max(0) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_attempts_and_shifts_the_clock() {
        let mut scheduler = RetryScheduler::new(2);
        assert!(scheduler.can_retry());
        scheduler.begin_attempt();
        assert!(scheduler.can_retry());
        scheduler.on_bad_message(16);
        assert_eq!(scheduler.clock_shift(), 1);
        scheduler.on_bad_message(16);
        assert_eq!(scheduler.clock_shift(), 2);
        scheduler.on_bad_message(17);
        assert_eq!(scheduler.clock_shift(), 1);
        scheduler.on_bad_message(64);
        assert_eq!(scheduler.clock_shift(), 1);
        scheduler.begin_attempt();
        assert!(!scheduler.can_retry());
        scheduler.exempt();
        assert!(scheduler.can_retry());
        scheduler.reset();
        assert!(scheduler.can_retry());
        assert_eq!(RetryScheduler::new(0).max_attempts, 1);
    }

    #[test]
    fn tracks_flood_waits() {
        let mut flood = FloodWait::default();
        assert!(flood.duration().is_none());
        assert!(flood.on_error(5));
        assert_eq!(flood.duration(), Some(Duration::from_secs(5)));
        assert!(flood.on_error(3));
        assert_eq!(flood.duration(), Some(Duration::from_secs(3)));
        assert_eq!(flood.waits(), 2);
        assert_eq!(flood.total(), Duration::from_secs(8));
        assert!(!flood.on_error(0));
        flood.clear();
        assert_eq!(flood.duration(), None);
    }
}
