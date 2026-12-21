#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadMessageAction {
    Resend,
    ResendWithClockShift(i64),
    Fatal,
}

pub fn action_for(code: i32) -> BadMessageAction {
    match code {
        16 => BadMessageAction::ResendWithClockShift(1),
        17 => BadMessageAction::ResendWithClockShift(-1),
        32 | 48 | 64 => BadMessageAction::Resend,
        _ => BadMessageAction::Fatal,
    }
}

pub fn is_recoverable(code: i32) -> bool {
    action_for(code) != BadMessageAction::Fatal
}

pub const MAX_PAST_SECONDS: i64 = 300;
pub const MAX_FUTURE_SECONDS: i64 = 30;

pub fn server_message_time(msg_id: i64) -> i64 {
    msg_id >> 32
}

pub fn message_id_in_window(msg_id: i64, unix_time: i64) -> bool {
    let created = server_message_time(msg_id);
    created >= unix_time.saturating_sub(MAX_PAST_SECONDS)
        && created <= unix_time.saturating_add(MAX_FUTURE_SECONDS)
}

pub fn flood_wait_seconds(message: &str) -> Option<i64> {
    for prefix in ["FLOOD_WAIT_", "SLOWMODE_WAIT_"] {
        if let Some(value) = message.strip_prefix(prefix) {
            return value.trim().parse::<i64>().ok().filter(|wait| *wait > 0);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_bad_message_codes() {
        assert_eq!(action_for(16), BadMessageAction::ResendWithClockShift(1));
        assert_eq!(action_for(17), BadMessageAction::ResendWithClockShift(-1));
        assert_eq!(action_for(32), BadMessageAction::Resend);
        assert_eq!(action_for(48), BadMessageAction::Resend);
        assert_eq!(action_for(64), BadMessageAction::Resend);
        assert_eq!(action_for(18), BadMessageAction::Fatal);
        assert!(is_recoverable(64));
        assert!(!is_recoverable(18));
    }

    #[test]
    fn checks_the_message_time_window() {
        let now = 1_783_000_000i64;
        let fresh = now << 32 | 1;
        assert!(message_id_in_window(fresh, now));
        let old = (now - 301) << 32 | 1;
        assert!(!message_id_in_window(old, now));
        let edge = (now - 300) << 32 | 1;
        assert!(message_id_in_window(edge, now));
        let future = (now + 31) << 32 | 1;
        assert!(!message_id_in_window(future, now));
        assert_eq!(server_message_time(fresh), now);
    }

    #[test]
    fn parses_flood_waits() {
        assert_eq!(flood_wait_seconds("FLOOD_WAIT_420"), Some(420));
        assert_eq!(flood_wait_seconds("SLOWMODE_WAIT_30"), Some(30));
        assert_eq!(flood_wait_seconds("FLOOD_WAIT_0"), None);
        assert_eq!(flood_wait_seconds("FLOOD_WAIT_"), None);
        assert_eq!(flood_wait_seconds("AUTH_KEY_UNREGISTERED"), None);
    }
}
