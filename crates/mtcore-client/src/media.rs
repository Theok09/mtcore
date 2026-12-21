use mtcore_tl::{EncodeError, TlWriter};

pub use mtcore_protocol::generated::ids::{
    INPUT_FILE_LOCATION, UPLOAD_GET_FILE, UPLOAD_SAVE_BIG_FILE_PART, UPLOAD_SAVE_FILE_PART,
};
pub const SMALL_PART_BYTES: usize = 512 * 1024;
pub const BIG_PART_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaError {
    EmptyFile,
    TooManyParts,
    PartOutOfRange,
    Encoding(EncodeError),
    RetriesExhausted,
}

impl std::fmt::Display for MediaError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyFile => formatter.write_str("a file needs at least one byte"),
            Self::TooManyParts => formatter.write_str("the file needs too many parts"),
            Self::PartOutOfRange => formatter.write_str("the part is outside the plan"),
            Self::Encoding(error) => write!(formatter, "TL encoding failure: {error:?}"),
            Self::RetriesExhausted => formatter.write_str("the part exhausted its retries"),
        }
    }
}

impl std::error::Error for MediaError {}

impl From<EncodeError> for MediaError {
    fn from(error: EncodeError) -> Self {
        Self::Encoding(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UploadPlan {
    pub file_id: i64,
    pub total_parts: i32,
    pub part_bytes: usize,
    pub big: bool,
}

impl UploadPlan {
    pub fn new(file_id: i64, total_bytes: usize, part_bytes: usize) -> Result<Self, MediaError> {
        if total_bytes == 0 || part_bytes == 0 {
            return Err(MediaError::EmptyFile);
        }
        let parts = total_bytes.div_ceil(part_bytes);
        if parts > i32::MAX as usize {
            return Err(MediaError::TooManyParts);
        }
        Ok(Self {
            file_id,
            total_parts: parts as i32,
            part_bytes,
            big: false,
        })
    }

    pub fn small(file_id: i64, total_bytes: usize) -> Result<Self, MediaError> {
        Self::new(file_id, total_bytes, SMALL_PART_BYTES)
    }

    pub fn big(file_id: i64, total_bytes: usize) -> Result<Self, MediaError> {
        let mut plan = Self::new(file_id, total_bytes, BIG_PART_BYTES)?;
        plan.big = true;
        Ok(plan)
    }

    pub fn part_range(&self, part: i32, total_bytes: usize) -> Option<(usize, usize)> {
        if part < 0 || part >= self.total_parts {
            return None;
        }
        let start = part as usize * self.part_bytes;
        let end = (start + self.part_bytes).min(total_bytes);
        (start < end).then_some((start, end))
    }
}

pub fn save_part_request(
    file_id: i64,
    part: i32,
    total_parts: i32,
    chunk: &[u8],
    big: bool,
) -> Result<Vec<u8>, MediaError> {
    let mut writer = TlWriter::new(32 + chunk.len());
    if big {
        writer
            .write_u32(UPLOAD_SAVE_BIG_FILE_PART)
            .and_then(|()| writer.write_i64(file_id))
            .and_then(|()| writer.write_i32(part))
            .and_then(|()| writer.write_i32(total_parts))
            .and_then(|()| writer.write_bytes(chunk))?;
    } else {
        writer
            .write_u32(UPLOAD_SAVE_FILE_PART)
            .and_then(|()| writer.write_i64(file_id))
            .and_then(|()| writer.write_i32(part))
            .and_then(|()| writer.write_bytes(chunk))?;
    }
    Ok(writer.into_vec())
}

pub fn get_file_request(
    volume_id: i64,
    local_id: i32,
    secret: i64,
    file_reference: &[u8],
    offset: i64,
    limit: i32,
) -> Result<Vec<u8>, MediaError> {
    let mut writer = TlWriter::new(96 + file_reference.len());
    writer
        .write_u32(UPLOAD_GET_FILE)
        .and_then(|()| writer.write_i32(0))
        .and_then(|()| writer.write_u32(INPUT_FILE_LOCATION))
        .and_then(|()| writer.write_i64(volume_id))
        .and_then(|()| writer.write_i32(local_id))
        .and_then(|()| writer.write_i64(secret))
        .and_then(|()| writer.write_bytes(file_reference))
        .and_then(|()| writer.write_i64(offset))
        .and_then(|()| writer.write_i32(limit))?;
    Ok(writer.into_vec())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadRequest {
    pub part: i32,
    pub body: Vec<u8>,
}

#[derive(Debug)]
pub struct MediaScheduler<'a> {
    plan: UploadPlan,
    data: &'a [u8],
    next_part: i32,
    pending: Option<i32>,
    in_flight: Option<i32>,
    retries: u8,
    max_retries: u8,
    completed: i32,
}

impl<'a> MediaScheduler<'a> {
    pub fn new(plan: UploadPlan, data: &'a [u8]) -> Result<Self, MediaError> {
        if plan.total_parts <= 0 || data.is_empty() {
            return Err(MediaError::EmptyFile);
        }
        Ok(Self {
            plan,
            data,
            next_part: 0,
            pending: None,
            in_flight: None,
            retries: 0,
            max_retries: 3,
            completed: 0,
        })
    }

    pub fn plan(&self) -> UploadPlan {
        self.plan
    }

    pub fn next_request(&mut self) -> Option<UploadRequest> {
        if self.in_flight.is_some() {
            return None;
        }
        let part = match self.pending.take() {
            Some(part) => part,
            None => {
                if self.next_part >= self.plan.total_parts {
                    return None;
                }
                let part = self.next_part;
                self.next_part += 1;
                part
            }
        };
        let (start, end) = self.plan.part_range(part, self.data.len())?;
        let body = save_part_request(
            self.plan.file_id,
            part,
            self.plan.total_parts,
            &self.data[start..end],
            self.plan.big,
        )
        .ok()?;
        self.in_flight = Some(part);
        Some(UploadRequest { part, body })
    }

    pub fn acknowledge(&mut self, part: i32, ok: bool) -> Result<bool, MediaError> {
        if self.in_flight != Some(part) {
            return Err(MediaError::PartOutOfRange);
        }
        self.in_flight = None;
        if ok {
            self.completed += 1;
            self.retries = 0;
            return Ok(self.is_complete());
        }
        self.retries = self.retries.saturating_add(1);
        if self.retries > self.max_retries {
            return Err(MediaError::RetriesExhausted);
        }
        self.pending = Some(part);
        Ok(false)
    }

    pub fn progress(&self) -> (i32, i32) {
        (self.completed, self.plan.total_parts)
    }

    pub fn is_complete(&self) -> bool {
        self.completed >= self.plan.total_parts
    }

    pub fn bytes_sent(&self) -> usize {
        self.completed as usize * self.plan.part_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_parts_for_small_and_big_uploads() {
        let plan = UploadPlan::small(7, 3 * SMALL_PART_BYTES + 5).expect("plan");
        assert_eq!(plan.total_parts, 4);
        assert!(!plan.big);
        assert_eq!(
            plan.part_range(3, 3 * SMALL_PART_BYTES + 5),
            Some((3 * SMALL_PART_BYTES, 3 * SMALL_PART_BYTES + 5))
        );
        assert_eq!(plan.part_range(4, 3 * SMALL_PART_BYTES + 5), None);
        let big = UploadPlan::big(9, 2_000_000).expect("big");
        assert!(big.big);
        assert_eq!(big.total_parts, 4);
        assert_eq!(UploadPlan::small(1, 0), Err(MediaError::EmptyFile));
        assert_eq!(UploadPlan::new(1, 10, 0), Err(MediaError::EmptyFile));
    }

    #[test]
    fn drives_a_full_upload_in_order() {
        let data = vec![0xabu8; 2 * SMALL_PART_BYTES + 10];
        let plan = UploadPlan::small(42, data.len()).expect("plan");
        let mut scheduler = MediaScheduler::new(plan, &data).expect("scheduler");
        assert_eq!(scheduler.progress(), (0, 3));
        let mut sent = Vec::new();
        while let Some(request) = scheduler.next_request() {
            sent.push(request.part);
            let done = scheduler.acknowledge(request.part, true).expect("ack");
            assert_eq!(done, request.part == 2);
        }
        assert_eq!(sent, vec![0, 1, 2]);
        assert!(scheduler.is_complete());
        assert_eq!(scheduler.next_request(), None);
        assert_eq!(scheduler.bytes_sent(), 3 * SMALL_PART_BYTES);
    }

    #[test]
    fn retries_a_failed_part_then_gives_up() {
        let data = vec![1u8; SMALL_PART_BYTES + 4];
        let plan = UploadPlan::small(5, data.len()).expect("plan");
        let mut scheduler = MediaScheduler::new(plan, &data).expect("scheduler");
        let request = scheduler.next_request().expect("request");
        assert_eq!(scheduler.next_request(), None);
        assert_eq!(scheduler.acknowledge(request.part, false), Ok(false));
        let retried = scheduler.next_request().expect("retry");
        assert_eq!(retried.part, 0);
        assert_eq!(
            scheduler.acknowledge(1, true),
            Err(MediaError::PartOutOfRange)
        );
        assert_eq!(scheduler.acknowledge(retried.part, false), Ok(false));
        let mut attempts = 0;
        loop {
            let request = scheduler.next_request().expect("retry");
            attempts += 1;
            match scheduler.acknowledge(request.part, false) {
                Ok(done) => assert!(!done),
                Err(error) => {
                    assert_eq!(error, MediaError::RetriesExhausted);
                    break;
                }
            }
            assert!(attempts <= 4);
        }
        assert!(attempts >= 2);
    }

    #[test]
    fn builds_part_and_download_requests() {
        let body = save_part_request(3, 1, 4, &[7, 8], true).expect("big part");
        assert_eq!(
            u32::from_le_bytes(body[..4].try_into().unwrap()),
            UPLOAD_SAVE_BIG_FILE_PART
        );
        let body = save_part_request(3, 1, 1, &[7], false).expect("small part");
        assert_eq!(
            u32::from_le_bytes(body[..4].try_into().unwrap()),
            UPLOAD_SAVE_FILE_PART
        );
        let body = get_file_request(11, 22, 33, &[4, 5], 1024, 1024).expect("get file");
        assert_eq!(
            u32::from_le_bytes(body[..4].try_into().unwrap()),
            UPLOAD_GET_FILE
        );
        assert_eq!(
            u32::from_le_bytes(body[8..12].try_into().unwrap()),
            INPUT_FILE_LOCATION
        );
    }
}
