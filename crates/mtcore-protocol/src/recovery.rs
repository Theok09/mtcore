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
    fn parses_flood_waits() {
        assert_eq!(flood_wait_seconds("FLOOD_WAIT_420"), Some(420));
        assert_eq!(flood_wait_seconds("SLOWMODE_WAIT_30"), Some(30));
        assert_eq!(flood_wait_seconds("FLOOD_WAIT_0"), None);
        assert_eq!(flood_wait_seconds("FLOOD_WAIT_"), None);
        assert_eq!(flood_wait_seconds("AUTH_KEY_UNREGISTERED"), None);
    }
}
