use crate::service_messages::{MSG_RESEND_REQ, MSGS_STATE_INFO, MSGS_STATE_REQ};
use mtcore_tl::{DecodeError, EncodeError, TlReader, TlWriter};

pub const MAX_STATE_IDS: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageStatus {
    Unknown,
    NotReceived,
    NotReceivedYet,
    Received,
}

impl MessageStatus {
    pub fn from_byte(byte: u8) -> Self {
        match byte & 0x07 {
            1 => Self::Unknown,
            2 => Self::NotReceived,
            3 => Self::NotReceivedYet,
            4 => Self::Received,
            _ => Self::Unknown,
        }
    }

    pub fn acknowledged(byte: u8) -> bool {
        byte & 0x08 != 0
    }

    pub fn processing(byte: u8) -> bool {
        byte & 0x20 != 0
    }

    pub fn answered(byte: u8) -> bool {
        byte & 0x40 != 0
    }

    pub fn needs_resend(byte: u8) -> bool {
        matches!(
            Self::from_byte(byte),
            Self::NotReceived | Self::NotReceivedYet
        )
    }

    pub fn confirmed(byte: u8) -> bool {
        Self::from_byte(byte) == Self::Received
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateInfo {
    pub request_id: i64,
    pub statuses: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateError {
    TooManyIds,
    EmptyIds,
    Encoding(EncodeError),
    Decoding(DecodeError),
    UnexpectedConstructor,
}

impl std::fmt::Display for StateError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooManyIds => formatter.write_str("too many message ids in one request"),
            Self::EmptyIds => formatter.write_str("a state request needs at least one message id"),
            Self::Encoding(error) => write!(formatter, "TL encoding failure: {error:?}"),
            Self::Decoding(error) => write!(formatter, "TL decoding failure: {error:?}"),
            Self::UnexpectedConstructor => formatter.write_str("unexpected constructor"),
        }
    }
}

impl std::error::Error for StateError {}

impl From<EncodeError> for StateError {
    fn from(error: EncodeError) -> Self {
        Self::Encoding(error)
    }
}

impl From<DecodeError> for StateError {
    fn from(error: DecodeError) -> Self {
        Self::Decoding(error)
    }
}

fn write_long_vector(writer: &mut TlWriter, ids: &[i64]) -> Result<(), StateError> {
    if ids.is_empty() {
        return Err(StateError::EmptyIds);
    }
    if ids.len() > MAX_STATE_IDS {
        return Err(StateError::TooManyIds);
    }
    writer.write_vector_len(ids.len(), false)?;
    for id in ids {
        writer.write_i64(*id)?;
    }
    Ok(())
}

pub fn msgs_state_req(ids: &[i64]) -> Result<Vec<u8>, StateError> {
    let mut writer = TlWriter::new(16 + ids.len() * 8);
    writer.write_u32(MSGS_STATE_REQ)?;
    write_long_vector(&mut writer, ids)?;
    Ok(writer.into_vec())
}

pub fn msg_resend_req(ids: &[i64]) -> Result<Vec<u8>, StateError> {
    let mut writer = TlWriter::new(16 + ids.len() * 8);
    writer.write_u32(MSG_RESEND_REQ)?;
    write_long_vector(&mut writer, ids)?;
    Ok(writer.into_vec())
}

pub fn parse_state_info(body: &[u8]) -> Result<StateInfo, StateError> {
    let mut reader = TlReader::new(body, body.len(), 4);
    if reader.read_u32()? != MSGS_STATE_INFO {
        return Err(StateError::UnexpectedConstructor);
    }
    let request_id = reader.read_i64()?;
    let statuses = reader.read_str()?.as_bytes().to_vec();
    Ok(StateInfo {
        request_id,
        statuses,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_state_and_resend_requests() {
        let body = msgs_state_req(&[4, 8, 12]).expect("state request");
        assert_eq!(
            u32::from_le_bytes(body[..4].try_into().unwrap()),
            MSGS_STATE_REQ
        );
        assert_eq!(u32::from_le_bytes(body[4..8].try_into().unwrap()), 3);
        assert_eq!(i64::from_le_bytes(body[8..16].try_into().unwrap()), 4);
        let body = msg_resend_req(&[16]).expect("resend request");
        assert_eq!(
            u32::from_le_bytes(body[..4].try_into().unwrap()),
            MSG_RESEND_REQ
        );
        assert_eq!(msgs_state_req(&[]), Err(StateError::EmptyIds));
        assert_eq!(
            msgs_state_req(&vec![1; MAX_STATE_IDS + 1]),
            Err(StateError::TooManyIds)
        );
    }

    #[test]
    fn parses_state_info() {
        let mut body = Vec::new();
        body.extend_from_slice(&MSGS_STATE_INFO.to_le_bytes());
        body.extend_from_slice(&77i64.to_le_bytes());
        let statuses = [4u8, 0x0c, 2];
        body.push(statuses.len() as u8);
        body.extend_from_slice(&statuses);
        body.extend_from_slice(&[0, 0]);
        let info = parse_state_info(&body).expect("state info");
        assert_eq!(info.request_id, 77);
        assert_eq!(info.statuses, statuses);
        assert_eq!(MessageStatus::from_byte(4), MessageStatus::Received);
        assert!(MessageStatus::acknowledged(0x0c));
        assert!(!MessageStatus::acknowledged(0x04));
        assert!(MessageStatus::processing(0x24));
        assert!(MessageStatus::answered(0x44));
        assert!(MessageStatus::needs_resend(2));
        assert!(MessageStatus::needs_resend(3));
        assert!(!MessageStatus::needs_resend(1));
        assert!(MessageStatus::confirmed(4));
        assert!(!MessageStatus::confirmed(1));
        assert!(!MessageStatus::needs_resend(4));
        assert_eq!(MessageStatus::from_byte(9), MessageStatus::Unknown);
        assert_eq!(
            MessageStatus::from_byte(4 | 8 | 32),
            MessageStatus::Received
        );
        assert_eq!(MessageStatus::from_byte(2 | 16), MessageStatus::NotReceived);
        assert_eq!(MessageStatus::from_byte(4 | 128), MessageStatus::Received);
        assert!(MessageStatus::confirmed(4 | 8 | 64));
        assert_eq!(
            parse_state_info(&[0u8; 4]),
            Err(StateError::UnexpectedConstructor)
        );
    }
}
