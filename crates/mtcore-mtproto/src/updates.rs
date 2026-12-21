use crate::tl::UPDATES_TOO_LONG;
use mtcore_tl::{DecodeError, EncodeError, TlReader, TlWriter};

pub const GET_STATE: u32 = 0xedd4_882a;
pub const GET_DIFFERENCE: u32 = 0x2593_9651;
pub const UPDATES_STATE: u32 = 0xa56c_2a3e;
pub const UPDATES_DIFFERENCE_EMPTY: u32 = 0x5d75_a6a5;
pub const UPDATES_DIFFERENCE_SLICE: u32 = 0x4afe_8e5a;
pub const UPDATES_DIFFERENCE_TOO_LONG: u32 = 0x4e72_b1ea;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UpdateState {
    pub pts: i32,
    pub qts: i32,
    pub date: i32,
    pub seq: i32,
    pub unread_count: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateError {
    UnexpectedConstructor,
    Truncated,
    Decoding(DecodeError),
    Encoding(EncodeError),
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnexpectedConstructor => formatter.write_str("unexpected update constructor"),
            Self::Truncated => formatter.write_str("truncated update payload"),
            Self::Decoding(error) => write!(formatter, "TL decoding failure: {error:?}"),
            Self::Encoding(error) => write!(formatter, "TL encoding failure: {error:?}"),
        }
    }
}

impl std::error::Error for UpdateError {}

impl From<DecodeError> for UpdateError {
    fn from(error: DecodeError) -> Self {
        Self::Decoding(error)
    }
}

impl From<EncodeError> for UpdateError {
    fn from(error: EncodeError) -> Self {
        Self::Encoding(error)
    }
}

pub fn get_state_request() -> Vec<u8> {
    GET_STATE.to_le_bytes().to_vec()
}

pub fn get_difference_request(state: &UpdateState) -> Result<Vec<u8>, UpdateError> {
    if state.pts <= 0 || state.date <= 0 || state.qts < 0 {
        return Err(UpdateError::UnexpectedConstructor);
    }
    let mut writer = TlWriter::new(32);
    writer.write_u32(GET_DIFFERENCE)?;
    writer.write_i32(0)?;
    writer.write_i32(state.pts)?;
    writer.write_i32(state.date)?;
    writer.write_i32(state.qts)?;
    Ok(writer.into_vec())
}

pub fn parse_state(body: &[u8]) -> Result<UpdateState, UpdateError> {
    let mut reader = TlReader::new(body, 4096, 8);
    if reader.read_u32()? != UPDATES_STATE {
        return Err(UpdateError::UnexpectedConstructor);
    }
    Ok(UpdateState {
        pts: reader.read_i32()?,
        qts: reader.read_i32()?,
        date: reader.read_i32()?,
        seq: reader.read_i32()?,
        unread_count: reader.read_i32()?,
    })
}

pub fn is_updates_too_long(body: &[u8]) -> bool {
    body.len() >= 4
        && u32::from_le_bytes(body[..4].try_into().unwrap_or_default()) == UPDATES_TOO_LONG
}

pub fn difference_constructor(body: &[u8]) -> Option<u32> {
    if body.len() < 4 {
        return None;
    }
    Some(u32::from_le_bytes(body[..4].try_into().unwrap_or_default()))
}

pub fn difference_is_empty(body: &[u8]) -> bool {
    difference_constructor(body) == Some(UPDATES_DIFFERENCE_EMPTY)
}

pub fn difference_is_too_long(body: &[u8]) -> bool {
    difference_constructor(body) == Some(UPDATES_DIFFERENCE_TOO_LONG)
}

pub fn difference_is_slice(body: &[u8]) -> bool {
    difference_constructor(body) == Some(UPDATES_DIFFERENCE_SLICE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_state_requests() {
        assert_eq!(get_state_request(), GET_STATE.to_le_bytes());
        let state = UpdateState {
            pts: 120,
            qts: 3,
            date: 1_783_000_000,
            seq: 5,
            unread_count: 0,
        };
        let request = get_difference_request(&state).expect("request");
        assert_eq!(request.len(), 20);
        assert_eq!(
            u32::from_le_bytes(request[..4].try_into().unwrap()),
            GET_DIFFERENCE
        );
        assert_eq!(i32::from_le_bytes(request[8..12].try_into().unwrap()), 120);
        assert!(get_difference_request(&UpdateState::default()).is_err());
    }

    #[test]
    fn parses_update_state() {
        let mut body = Vec::new();
        body.extend_from_slice(&UPDATES_STATE.to_le_bytes());
        body.extend_from_slice(&120i32.to_le_bytes());
        body.extend_from_slice(&3i32.to_le_bytes());
        body.extend_from_slice(&1_783_000_000i32.to_le_bytes());
        body.extend_from_slice(&5i32.to_le_bytes());
        body.extend_from_slice(&9i32.to_le_bytes());
        assert_eq!(
            parse_state(&body).unwrap(),
            UpdateState {
                pts: 120,
                qts: 3,
                date: 1_783_000_000,
                seq: 5,
                unread_count: 9
            }
        );
        assert_eq!(
            parse_state(&UPDATES_STATE.to_le_bytes()),
            Err(UpdateError::Decoding(DecodeError::Incomplete))
        );
        assert_eq!(
            parse_state(&[0u8; 8]),
            Err(UpdateError::UnexpectedConstructor)
        );
    }

    #[test]
    fn recognizes_difference_markers() {
        assert!(difference_is_empty(&UPDATES_DIFFERENCE_EMPTY.to_le_bytes()));
        assert!(difference_is_too_long(
            &UPDATES_DIFFERENCE_TOO_LONG.to_le_bytes()
        ));
        assert!(difference_is_slice(&UPDATES_DIFFERENCE_SLICE.to_le_bytes()));
        assert!(!difference_is_empty(&[0u8; 4]));
        assert_eq!(difference_constructor(&[]), None);
        assert!(is_updates_too_long(&UPDATES_TOO_LONG.to_le_bytes()));
    }
}
