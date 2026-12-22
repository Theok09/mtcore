use mtcore_protocol::UPDATES_TOO_LONG;
use mtcore_schema::{Schema, SchemaError, Value};
use mtcore_tl::{DecodeError, EncodeError, TlReader, TlWriter};
use std::collections::VecDeque;

pub const GET_STATE: u32 = 0xedd4_882a;
pub const GET_DIFFERENCE: u32 = 0x2593_9651;
pub const UPDATES_STATE: u32 = 0xa56c_2a3e;
pub const UPDATES_DIFFERENCE_EMPTY: u32 = 0x5d75_a6a5;
pub const UPDATES_DIFFERENCE_SLICE: u32 = 0x4afe_8e5a;
pub const UPDATES_DIFFERENCE_TOO_LONG: u32 = 0x4e72_b1ea;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observation {
    Applied,
    Duplicate,
    Gap { expected: i32, received: i32 },
}

#[derive(Debug)]
pub struct UpdateSynchronizer {
    state: UpdateState,
    needs_difference: bool,
    applied: u64,
    duplicates: u64,
    gaps: u64,
}

impl UpdateSynchronizer {
    pub fn new(state: UpdateState) -> Self {
        Self {
            state,
            needs_difference: false,
            applied: 0,
            duplicates: 0,
            gaps: 0,
        }
    }

    pub fn state(&self) -> UpdateState {
        self.state
    }

    pub fn observe(&mut self, pts: i32, pts_count: i32) -> Observation {
        if pts <= self.state.pts {
            self.duplicates = self.duplicates.saturating_add(1);
            return Observation::Duplicate;
        }
        if pts_count <= 0 {
            self.gaps = self.gaps.saturating_add(1);
            self.needs_difference = true;
            return Observation::Gap {
                expected: self.state.pts + 1,
                received: pts,
            };
        }
        let expected = self.state.pts.saturating_add(pts_count);
        if pts != expected {
            self.gaps = self.gaps.saturating_add(1);
            self.needs_difference = true;
            return Observation::Gap {
                expected,
                received: pts,
            };
        }
        self.state.pts = pts;
        self.applied = self.applied.saturating_add(1);
        Observation::Applied
    }

    pub fn apply_difference(&mut self, summary: &DifferenceSummary) -> bool {
        if let Some(pts) = summary.too_long_pts {
            self.needs_difference = true;
            return pts > self.state.pts;
        }
        if summary.state.pts >= self.state.pts {
            self.state = summary.state;
            self.needs_difference = false;
            return false;
        }
        self.needs_difference = true;
        true
    }

    pub fn needs_difference(&self) -> bool {
        self.needs_difference
    }

    pub fn mark_needs_difference(&mut self) {
        self.needs_difference = true;
    }

    pub fn applied(&self) -> u64 {
        self.applied
    }

    pub fn duplicates(&self) -> u64 {
        self.duplicates
    }

    pub fn gaps(&self) -> u64 {
        self.gaps
    }
}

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
    Schema(SchemaError),
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnexpectedConstructor => formatter.write_str("unexpected update constructor"),
            Self::Truncated => formatter.write_str("truncated update payload"),
            Self::Decoding(error) => write!(formatter, "TL decoding failure: {error:?}"),
            Self::Encoding(error) => write!(formatter, "TL encoding failure: {error:?}"),
            Self::Schema(error) => write!(formatter, "schema decoding failure: {error}"),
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

impl From<SchemaError> for UpdateError {
    fn from(error: SchemaError) -> Self {
        Self::Schema(error)
    }
}

const DIFFERENCE: &str = "updates.difference";
const DIFFERENCE_SLICE: &str = "updates.differenceSlice";
const DIFFERENCE_TOO_LONG: &str = "updates.differenceTooLong";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DifferenceSummary {
    pub state: UpdateState,
    pub new_message_count: usize,
    pub encrypted_message_count: usize,
    pub update_pts: Vec<i32>,
    pub update_kinds: Vec<String>,
    pub too_long_pts: Option<i32>,
}

impl DifferenceSummary {
    pub fn is_empty(&self) -> bool {
        self.new_message_count == 0
            && self.encrypted_message_count == 0
            && self.update_pts.is_empty()
            && self.update_kinds.is_empty()
    }
}

pub fn summarize_difference(
    schema: &Schema,
    body: &[u8],
) -> Result<DifferenceSummary, UpdateError> {
    let value = schema.decode(body)?;
    let name = value
        .object_name()
        .ok_or(UpdateError::UnexpectedConstructor)?;
    if name == DIFFERENCE_TOO_LONG {
        let pts = value
            .field("pts")
            .and_then(Value::as_int)
            .ok_or(UpdateError::UnexpectedConstructor)?;
        return Ok(DifferenceSummary {
            state: UpdateState {
                pts,
                ..UpdateState::default()
            },
            too_long_pts: Some(pts),
            ..DifferenceSummary::default()
        });
    }
    if name != DIFFERENCE && name != DIFFERENCE_SLICE {
        return Err(UpdateError::UnexpectedConstructor);
    }
    let state_value = value
        .field("state")
        .or_else(|| value.field("intermediate_state"))
        .ok_or(UpdateError::UnexpectedConstructor)?;
    let state = state_from_value(state_value).ok_or(UpdateError::UnexpectedConstructor)?;
    let mut summary = DifferenceSummary {
        state,
        ..DifferenceSummary::default()
    };
    if let Some(messages) = value.field("new_messages").and_then(Value::as_vector) {
        summary.new_message_count = messages.len();
    }
    if let Some(messages) = value
        .field("new_encrypted_messages")
        .and_then(Value::as_vector)
    {
        summary.encrypted_message_count = messages.len();
    }
    if let Some(updates) = value.field("other_updates").and_then(Value::as_vector) {
        for update in updates {
            if let Some(pts) = update.field("pts").and_then(Value::as_int) {
                summary.update_pts.push(pts);
            }
            if let Some(kind) = update.object_name() {
                summary.update_kinds.push(kind.to_string());
            }
        }
    }
    Ok(summary)
}

pub fn state_from_value(value: &Value) -> Option<UpdateState> {
    let name = value.object_name()?;
    if name != "updates.state" {
        return None;
    }
    Some(UpdateState {
        pts: value.field("pts")?.as_int()?,
        qts: value.field("qts")?.as_int()?,
        date: value.field("date")?.as_int()?,
        seq: value.field("seq")?.as_int()?,
        unread_count: value.field("unread_count")?.as_int()?,
    })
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

    fn vector(count: u32, payload: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(&0x1cb5_c415u32.to_le_bytes());
        output.extend_from_slice(&count.to_le_bytes());
        output.extend_from_slice(payload);
        output
    }

    fn state_bytes(pts: i32) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&UPDATES_STATE.to_le_bytes());
        for value in [pts, 2, 1_783_000_000, 9, 4] {
            body.extend_from_slice(&value.to_le_bytes());
        }
        body
    }

    fn message_empty() -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0x90a6_ca84u32.to_le_bytes());
        body.extend_from_slice(&0i32.to_le_bytes());
        body.extend_from_slice(&21i32.to_le_bytes());
        body
    }

    fn delete_messages(pts: i32) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0xa20d_b0e5u32.to_le_bytes());
        body.extend_from_slice(&vector(1, &77i32.to_le_bytes()));
        body.extend_from_slice(&pts.to_le_bytes());
        body.extend_from_slice(&1i32.to_le_bytes());
        body
    }

    fn difference(pts: i32, intermediate: bool) -> Vec<u8> {
        let mut body = Vec::new();
        let constructor = if intermediate {
            0x07c5_2f53u32
        } else {
            0xb78f_ca40u32
        };
        body.extend_from_slice(&constructor.to_le_bytes());
        body.extend_from_slice(&0i32.to_le_bytes());
        body.extend_from_slice(&vector(1, &message_empty()));
        body.extend_from_slice(&vector(0, &[]));
        body.extend_from_slice(&vector(
            2,
            &[delete_messages(pts - 1), delete_messages(pts)].concat(),
        ));
        body.extend_from_slice(&vector(0, &[]));
        body.extend_from_slice(&vector(0, &[]));
        body.extend_from_slice(&state_bytes(pts));
        body
    }

    #[test]
    fn summarizes_differences_with_schema() {
        let schema = Schema::embedded().expect("schema");
        let summary = summarize_difference(schema, &difference(120, false)).expect("summary");
        assert_eq!(summary.state.pts, 120);
        assert_eq!(summary.state.seq, 9);
        assert_eq!(summary.state.unread_count, 4);
        assert_eq!(summary.new_message_count, 1);
        assert_eq!(summary.encrypted_message_count, 0);
        assert_eq!(summary.update_pts, vec![119, 120]);
        assert_eq!(
            summary.update_kinds,
            vec![
                "updateDeleteMessages".to_string(),
                "updateDeleteMessages".to_string()
            ]
        );
        assert!(!summary.is_empty());
        let slice = summarize_difference(schema, &difference(60, true)).expect("slice");
        assert_eq!(slice.state.pts, 60);
    }

    #[test]
    fn reports_too_long_differences() {
        let schema = Schema::embedded().expect("schema");
        let mut body = 0x4afe_8f6du32.to_le_bytes().to_vec();
        body.extend_from_slice(&900i32.to_le_bytes());
        let summary = summarize_difference(schema, &body).expect("too long");
        assert_eq!(summary.too_long_pts, Some(900));
        assert_eq!(summary.state.pts, 900);
        assert!(summary.is_empty());
    }

    #[test]
    fn rejects_unrelated_bodies() {
        let schema = Schema::embedded().expect("schema");
        assert_eq!(
            summarize_difference(schema, &state_bytes(5)),
            Err(UpdateError::UnexpectedConstructor)
        );
        assert!(matches!(
            summarize_difference(schema, &[0u8; 4]),
            Err(UpdateError::Schema(_))
        ));
        assert!(state_from_value(&Value::Int(1)).is_none());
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

pub const DEFAULT_QUEUE_LIMIT: usize = 64;

#[derive(Debug)]
pub struct UpdateQueue {
    items: VecDeque<Vec<u8>>,
    limit: usize,
    dropped: u64,
}

impl Default for UpdateQueue {
    fn default() -> Self {
        Self::new(DEFAULT_QUEUE_LIMIT)
    }
}

impl UpdateQueue {
    pub fn new(limit: usize) -> Self {
        Self {
            items: VecDeque::new(),
            limit: limit.max(1),
            dropped: 0,
        }
    }

    pub fn push(&mut self, body: Vec<u8>) {
        while self.items.len() >= self.limit {
            self.items.pop_front();
            self.dropped = self.dropped.saturating_add(1);
        }
        self.items.push_back(body);
    }

    pub fn pop(&mut self) -> Option<Vec<u8>> {
        self.items.pop_front()
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    pub fn limit(&self) -> usize {
        self.limit
    }
}

#[cfg(test)]
mod synchronizer_tests {
    use super::*;

    fn state(pts: i32) -> UpdateState {
        UpdateState {
            pts,
            qts: 2,
            date: 1_783_000_000,
            seq: 4,
            unread_count: 0,
        }
    }

    #[test]
    fn applies_in_order_and_detects_duplicates() {
        let mut sync = UpdateSynchronizer::new(state(10));
        assert_eq!(sync.observe(11, 1), Observation::Applied);
        assert_eq!(sync.state().pts, 11);
        assert_eq!(sync.observe(11, 1), Observation::Duplicate);
        assert_eq!(sync.observe(10, 1), Observation::Duplicate);
        assert_eq!(sync.observe(13, 2), Observation::Applied);
        assert_eq!(sync.state().pts, 13);
        assert!(!sync.needs_difference());
        assert_eq!(sync.applied(), 2);
        assert_eq!(sync.duplicates(), 2);
    }

    #[test]
    fn reports_gaps_and_recovers_from_a_difference() {
        let mut sync = UpdateSynchronizer::new(state(10));
        assert_eq!(
            sync.observe(14, 1),
            Observation::Gap {
                expected: 11,
                received: 14
            }
        );
        assert!(sync.needs_difference());
        assert_eq!(sync.gaps(), 1);
        let summary = DifferenceSummary {
            state: state(20),
            ..DifferenceSummary::default()
        };
        assert!(!sync.apply_difference(&summary));
        assert!(!sync.needs_difference());
        assert_eq!(sync.state().pts, 20);
        assert_eq!(sync.observe(21, 1), Observation::Applied);
        let behind = DifferenceSummary {
            state: state(5),
            ..DifferenceSummary::default()
        };
        assert!(sync.apply_difference(&behind));
        assert!(sync.needs_difference());
    }
}

#[cfg(test)]
mod queue_tests {
    use super::*;

    #[test]
    fn keeps_the_newest_updates_within_the_limit() {
        let mut queue = UpdateQueue::new(2);
        queue.push(vec![1]);
        queue.push(vec![2]);
        queue.push(vec![3]);
        assert_eq!(queue.len(), 2);
        assert_eq!(queue.dropped(), 1);
        assert_eq!(queue.pop(), Some(vec![2]));
        assert_eq!(queue.pop(), Some(vec![3]));
        assert_eq!(queue.pop(), None);
        assert!(queue.is_empty());
        assert_eq!(UpdateQueue::new(0).limit(), 1);
    }
}
