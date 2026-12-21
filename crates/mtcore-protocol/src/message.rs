#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Incoming {
    RpcResult {
        request_id: i64,
        body: Vec<u8>,
    },
    RpcError {
        request_id: i64,
        code: i32,
        message: String,
    },
    Update {
        body: Vec<u8>,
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
        body: Vec<u8>,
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
