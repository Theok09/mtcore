#[derive(Debug, Clone)]
pub struct Body {
    buffer: std::sync::Arc<Vec<u8>>,
    start: usize,
    end: usize,
}

impl Body {
    pub fn new(buffer: std::sync::Arc<Vec<u8>>, start: usize, end: usize) -> Self {
        let end = end.min(buffer.len());
        let start = start.min(end);
        Self { buffer, start, end }
    }

    pub fn from_vec(bytes: Vec<u8>) -> Self {
        let end = bytes.len();
        Self {
            buffer: std::sync::Arc::new(bytes),
            start: 0,
            end,
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buffer[self.start..self.end]
    }

    pub fn to_vec(&self) -> Vec<u8> {
        self.as_slice().to_vec()
    }

    pub fn len(&self) -> usize {
        self.end - self.start
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn shared(buffer: &std::sync::Arc<Vec<u8>>) -> Self {
        let end = buffer.len();
        Self {
            buffer: std::sync::Arc::clone(buffer),
            start: 0,
            end,
        }
    }
}

impl std::ops::Deref for Body {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl PartialEq for Body {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for Body {}

impl PartialEq<Vec<u8>> for Body {
    fn eq(&self, other: &Vec<u8>) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl PartialEq<Body> for Vec<u8> {
    fn eq(&self, other: &Body) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl PartialEq<&[u8]> for Body {
    fn eq(&self, other: &&[u8]) -> bool {
        self.as_slice() == *other
    }
}

impl std::fmt::Display for Body {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "body of {} bytes", self.len())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Incoming {
    RpcResult {
        request_id: i64,
        body: Body,
    },
    RpcError {
        request_id: i64,
        code: i32,
        message: String,
    },
    Update {
        body: Body,
    },
    Pong {
        ping_id: i64,
        message_id: i64,
    },
    Ping {
        ping_id: i64,
        message_id: i64,
    },
    NewSession {
        first_message_id: i64,
        unique_id: i64,
        salt: i64,
    },
    FutureSalts {
        request_id: i64,
        now: i32,
        salts: Vec<crate::salt::FutureSalt>,
    },
    Acknowledged {
        message_ids: Vec<i64>,
    },
    BadServerSalt {
        bad_message_id: i64,
        error_code: i32,
        new_salt: i64,
    },
    BadMessage {
        bad_message_id: i64,
        error_code: i32,
    },
    StateInfo {
        request_id: i64,
        statuses: Vec<u8>,
    },
    Compressed {
        constructor: u32,
    },
    Unsupported {
        constructor: u32,
        body: Body,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message<'a> {
    pub body: &'a [u8],
    pub content_related: bool,
}

impl<'a> Message<'a> {
    pub fn new(body: &'a [u8], content_related: bool) -> Self {
        Self {
            body,
            content_related,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Entry {
    pub msg_id: i64,
    pub seq_no: i32,
    pub body: Vec<u8>,
}
