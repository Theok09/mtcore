use mtcore_schema::{Schema, SchemaError, Value};
use mtcore_tl::{EncodeError, TlWriter};

pub const MESSAGES_GET_DIALOGS: u32 = 0xa0f4_cb4f;
pub const MESSAGES_GET_HISTORY: u32 = 0x4423_e6c5;
pub const MESSAGES_SEND_MESSAGE: u32 = 0x983f_9745;
pub const AUTH_LOG_OUT: u32 = 0x3e72_ba19;
pub const UPDATES_GET_STATE: u32 = 0xedd4_882a;
pub const UPDATES_GET_DIFFERENCE: u32 = 0x19c2_f763;

pub const INPUT_PEER_EMPTY: u32 = 0x7f3b_18ea;
pub const INPUT_PEER_SELF: u32 = 0x7da0_7ec9;
pub const INPUT_PEER_USER: u32 = 0xdde8_a54c;
pub const INPUT_PEER_CHAT: u32 = 0x35a9_5cb9;
pub const INPUT_PEER_CHANNEL: u32 = 0x27bc_bbfc;

pub const DIALOGS_PAGE: i32 = 50;
pub const HISTORY_PAGE: i32 = 50;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChatError {
    InvalidPeer,
    Unexpected(String),
    Schema(SchemaError),
    Encode(EncodeError),
}

impl std::fmt::Display for ChatError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPeer => formatter.write_str(
                "a peer looks like self, user:<id>:<hash>, chat:<id> or channel:<id>:<hash>",
            ),
            Self::Unexpected(name) => write!(formatter, "unexpected answer {name}"),
            Self::Schema(error) => write!(formatter, "schema: {error}"),
            Self::Encode(error) => write!(formatter, "encode: {error:?}"),
        }
    }
}

impl std::error::Error for ChatError {}

impl From<SchemaError> for ChatError {
    fn from(error: SchemaError) -> Self {
        Self::Schema(error)
    }
}

impl From<EncodeError> for ChatError {
    fn from(error: EncodeError) -> Self {
        Self::Encode(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Peer {
    SelfPeer,
    User { id: i64, access_hash: i64 },
    Chat { id: i64 },
    Channel { id: i64, access_hash: i64 },
}

impl Peer {
    pub fn parse(text: &str) -> Result<Self, ChatError> {
        let parts: Vec<&str> = text.split(':').collect();
        let number = |value: &str| value.parse::<i64>().map_err(|_| ChatError::InvalidPeer);
        match parts.as_slice() {
            ["self"] => Ok(Self::SelfPeer),
            ["user", id, hash] => Ok(Self::User {
                id: number(id)?,
                access_hash: number(hash)?,
            }),
            ["chat", id] => Ok(Self::Chat { id: number(id)? }),
            ["channel", id, hash] => Ok(Self::Channel {
                id: number(id)?,
                access_hash: number(hash)?,
            }),
            _ => Err(ChatError::InvalidPeer),
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::SelfPeer => "self".to_string(),
            Self::User { id, access_hash } => format!("user:{id}:{access_hash}"),
            Self::Chat { id } => format!("chat:{id}"),
            Self::Channel { id, access_hash } => format!("channel:{id}:{access_hash}"),
        }
    }

    pub fn write(&self, writer: &mut TlWriter) -> Result<(), EncodeError> {
        match self {
            Self::SelfPeer => writer.write_u32(INPUT_PEER_SELF),
            Self::User { id, access_hash } => {
                writer.write_u32(INPUT_PEER_USER)?;
                writer.write_i64(*id)?;
                writer.write_i64(*access_hash)
            }
            Self::Chat { id } => {
                writer.write_u32(INPUT_PEER_CHAT)?;
                writer.write_i64(*id)
            }
            Self::Channel { id, access_hash } => {
                writer.write_u32(INPUT_PEER_CHANNEL)?;
                writer.write_i64(*id)?;
                writer.write_i64(*access_hash)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialogView {
    pub peer: Peer,
    pub title: String,
    pub top_message: i32,
    pub unread_count: i32,
    pub pinned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageView {
    pub id: i32,
    pub date: i32,
    pub out: bool,
    pub service: bool,
    pub text: String,
    pub peer: Peer,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DifferenceView {
    pub messages: Vec<MessageView>,
    pub other_updates: usize,
    pub state: Option<(i32, i32, i32)>,
    pub empty_date: Option<i32>,
    pub complete: bool,
}

pub fn get_dialogs_request(limit: i32) -> Result<Vec<u8>, ChatError> {
    let mut writer = TlWriter::new(64);
    writer.write_u32(MESSAGES_GET_DIALOGS)?;
    writer.write_i32(0)?;
    writer.write_i32(0)?;
    writer.write_i32(0)?;
    writer.write_u32(INPUT_PEER_EMPTY)?;
    writer.write_i32(limit)?;
    writer.write_i64(0)?;
    Ok(writer.into_vec())
}

pub fn get_history_request(peer: &Peer, limit: i32) -> Result<Vec<u8>, ChatError> {
    let mut writer = TlWriter::new(64);
    writer.write_u32(MESSAGES_GET_HISTORY)?;
    peer.write(&mut writer)?;
    writer.write_i32(0)?;
    writer.write_i32(0)?;
    writer.write_i32(0)?;
    writer.write_i32(limit)?;
    writer.write_i32(0)?;
    writer.write_i32(0)?;
    writer.write_i64(0)?;
    Ok(writer.into_vec())
}

pub fn send_message_request(peer: &Peer, text: &str, random_id: i64) -> Result<Vec<u8>, ChatError> {
    let mut writer = TlWriter::new(64 + text.len());
    writer.write_u32(MESSAGES_SEND_MESSAGE)?;
    writer.write_i32(0)?;
    peer.write(&mut writer)?;
    writer.write_str(text)?;
    writer.write_i64(random_id)?;
    Ok(writer.into_vec())
}

pub fn get_state_request() -> Vec<u8> {
    UPDATES_GET_STATE.to_le_bytes().to_vec()
}

pub fn get_difference_request(pts: i32, qts: i32, date: i32) -> Result<Vec<u8>, ChatError> {
    let mut writer = TlWriter::new(32);
    writer.write_u32(UPDATES_GET_DIFFERENCE)?;
    writer.write_i32(0)?;
    writer.write_i32(pts)?;
    writer.write_i32(date)?;
    writer.write_i32(qts)?;
    Ok(writer.into_vec())
}

pub fn parse_state(body: &[u8]) -> Result<(i32, i32, i32), ChatError> {
    let value = schema().decode(body)?;
    match value.object_name() {
        Some("updates.state") => {}
        Some(other) => return Err(ChatError::Unexpected(other.to_string())),
        None => return Err(ChatError::Unexpected("not an object".to_string())),
    }
    Ok((
        value.field("pts").and_then(Value::as_int).unwrap_or(0),
        value.field("qts").and_then(Value::as_int).unwrap_or(0),
        value.field("date").and_then(Value::as_int).unwrap_or(0),
    ))
}

pub fn log_out_request() -> Vec<u8> {
    AUTH_LOG_OUT.to_le_bytes().to_vec()
}

fn schema() -> &'static Schema {
    static SCHEMA: std::sync::OnceLock<Option<&'static Schema>> = std::sync::OnceLock::new();
    SCHEMA
        .get_or_init(|| Schema::embedded().ok())
        .as_ref()
        .copied()
        .unwrap_or_else(|| unreachable!("the vendored schema is embedded"))
}

fn peer_of(value: &Value) -> Option<Peer> {
    match value.object_name()? {
        "peerUser" => Some(Peer::User {
            id: value.field("user_id")?.as_long()?,
            access_hash: 0,
        }),
        "peerChat" => Some(Peer::Chat {
            id: value.field("chat_id")?.as_long()?,
        }),
        "peerChannel" => Some(Peer::Channel {
            id: value.field("channel_id")?.as_long()?,
            access_hash: 0,
        }),
        _ => None,
    }
}

#[derive(Default)]
struct Directory {
    users: Vec<(i64, i64, String)>,
    chats: Vec<(i64, i64, String)>,
}

impl Directory {
    fn read(value: &Value) -> Self {
        let mut users = Vec::new();
        if let Some(items) = value.field("users").and_then(Value::as_vector) {
            for user in items {
                let Some(id) = user.field("id").and_then(Value::as_long) else {
                    continue;
                };
                let access_hash = user
                    .field("access_hash")
                    .and_then(Value::as_long)
                    .unwrap_or(0);
                let mut name = String::new();
                if let Some(first) = user.field("first_name").and_then(Value::as_str) {
                    name.push_str(first);
                }
                if let Some(last) = user.field("last_name").and_then(Value::as_str) {
                    if !name.is_empty() {
                        name.push(' ');
                    }
                    name.push_str(last);
                }
                if name.is_empty() {
                    if let Some(username) = user.field("username").and_then(Value::as_str) {
                        name = format!("@{username}");
                    }
                }
                users.push((id, access_hash, name));
            }
        }
        let mut chats = Vec::new();
        if let Some(items) = value.field("chats").and_then(Value::as_vector) {
            for chat in items {
                let Some(id) = chat.field("id").and_then(Value::as_long) else {
                    continue;
                };
                let access_hash = chat
                    .field("access_hash")
                    .and_then(Value::as_long)
                    .unwrap_or(0);
                let title = chat
                    .field("title")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                chats.push((id, access_hash, title));
            }
        }
        Self { users, chats }
    }

    fn resolve(&self, peer: Peer) -> (Peer, String) {
        match peer {
            Peer::User { id, .. } => {
                let found = self.users.iter().find(|(user, _, _)| *user == id);
                (
                    Peer::User {
                        id,
                        access_hash: found.map_or(0, |(_, hash, _)| *hash),
                    },
                    found.map(|(_, _, name)| name.clone()).unwrap_or_default(),
                )
            }
            Peer::Chat { id } => (
                peer,
                self.chats
                    .iter()
                    .find(|(chat, _, _)| *chat == id)
                    .map(|(_, _, title)| title.clone())
                    .unwrap_or_default(),
            ),
            Peer::Channel { id, .. } => {
                let found = self.chats.iter().find(|(chat, _, _)| *chat == id);
                (
                    Peer::Channel {
                        id,
                        access_hash: found.map_or(0, |(_, hash, _)| *hash),
                    },
                    found.map(|(_, _, title)| title.clone()).unwrap_or_default(),
                )
            }
            Peer::SelfPeer => (peer, "saved messages".to_string()),
        }
    }
}

fn message_of(value: &Value, directory: &Directory) -> Option<MessageView> {
    let name = value.object_name()?;
    if name != "message" && name != "messageService" {
        return None;
    }
    let peer = value
        .field("peer_id")
        .and_then(peer_of)
        .map(|peer| directory.resolve(peer).0)?;
    Some(MessageView {
        id: value.field("id").and_then(Value::as_int)?,
        date: value.field("date").and_then(Value::as_int).unwrap_or(0),
        out: value.field("out").and_then(Value::as_bool).unwrap_or(false),
        service: name == "messageService",
        text: value
            .field("message")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        peer,
    })
}

pub fn parse_dialogs(body: &[u8]) -> Result<Vec<DialogView>, ChatError> {
    let value = schema().decode(body)?;
    match value.object_name() {
        Some("messages.dialogs") | Some("messages.dialogsSlice") => {}
        Some(other) => return Err(ChatError::Unexpected(other.to_string())),
        None => return Err(ChatError::Unexpected("not an object".to_string())),
    }
    let directory = Directory::read(&value);
    let mut out = Vec::new();
    if let Some(items) = value.field("dialogs").and_then(Value::as_vector) {
        for dialog in items {
            let Some(peer) = dialog.field("peer").and_then(peer_of) else {
                continue;
            };
            let (peer, title) = directory.resolve(peer);
            out.push(DialogView {
                peer,
                title,
                top_message: dialog
                    .field("top_message")
                    .and_then(Value::as_int)
                    .unwrap_or(0),
                unread_count: dialog
                    .field("unread_count")
                    .and_then(Value::as_int)
                    .unwrap_or(0),
                pinned: dialog
                    .field("pinned")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            });
        }
    }
    Ok(out)
}

pub fn parse_history(body: &[u8]) -> Result<Vec<MessageView>, ChatError> {
    let value = schema().decode(body)?;
    match value.object_name() {
        Some("messages.messages")
        | Some("messages.messagesSlice")
        | Some("messages.channelMessages") => {}
        Some(other) => return Err(ChatError::Unexpected(other.to_string())),
        None => return Err(ChatError::Unexpected("not an object".to_string())),
    }
    let directory = Directory::read(&value);
    let mut out = Vec::new();
    if let Some(items) = value.field("messages").and_then(Value::as_vector) {
        for message in items {
            if let Some(view) = message_of(message, &directory) {
                out.push(view);
            }
        }
    }
    Ok(out)
}

pub fn parse_new_message(update: &[u8]) -> Result<Option<MessageView>, ChatError> {
    let value = schema().decode(update)?;
    if value.object_name() != Some("updateNewMessage") {
        return Ok(None);
    }
    let directory = Directory::default();
    Ok(value
        .field("message")
        .and_then(|message| message_of(message, &directory)))
}

pub fn parse_difference(body: &[u8]) -> Result<DifferenceView, ChatError> {
    let value = schema().decode(body)?;
    let name = value
        .object_name()
        .ok_or_else(|| ChatError::Unexpected("not an object".to_string()))?;
    if matches!(
        name,
        "updates.differenceTooLong" | "updates.differenceEmpty"
    ) {
        return Ok(DifferenceView {
            messages: Vec::new(),
            other_updates: 0,
            state: None,
            empty_date: value.field("date").and_then(Value::as_int),
            complete: name == "updates.differenceEmpty",
        });
    }
    if name != "updates.difference" && name != "updates.differenceSlice" {
        return Err(ChatError::Unexpected(name.to_string()));
    }
    let directory = Directory::read(&value);
    let mut messages = Vec::new();
    if let Some(items) = value.field("new_messages").and_then(Value::as_vector) {
        for message in items {
            if let Some(view) = message_of(message, &directory) {
                messages.push(view);
            }
        }
    }
    let other_updates = value
        .field("other_updates")
        .and_then(Value::as_vector)
        .map_or(0, <[Value]>::len);
    let state_value = value
        .field("state")
        .or_else(|| value.field("intermediate_state"));
    let state = state_value.and_then(|state| {
        Some((
            state.field("pts")?.as_int()?,
            state.field("qts")?.as_int()?,
            state.field("date")?.as_int()?,
        ))
    });
    Ok(DifferenceView {
        messages,
        other_updates,
        state,
        empty_date: None,
        complete: name == "updates.difference",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_user(writer: &mut TlWriter, id: i64, hash: i64, first: &str) {
        writer.write_u32(0x215c_4438).unwrap();
        writer.write_i32(7).unwrap();
        writer.write_i32(0).unwrap();
        writer.write_i64(id).unwrap();
        writer.write_i64(hash).unwrap();
        writer.write_str(first).unwrap();
        writer.write_str("Peer").unwrap();
    }

    fn peer_user(writer: &mut TlWriter, id: i64) {
        writer.write_u32(0x5951_1722).unwrap();
        writer.write_i64(id).unwrap();
    }

    #[test]
    fn builds_the_chat_requests() {
        let request = get_dialogs_request(50).expect("dialogs");
        assert_eq!(
            u32::from_le_bytes(request[..4].try_into().unwrap()),
            MESSAGES_GET_DIALOGS
        );
        let request = send_message_request(
            &Peer::User {
                id: 7,
                access_hash: 11,
            },
            "hello",
            5,
        )
        .expect("send");
        assert_eq!(
            u32::from_le_bytes(request[..4].try_into().unwrap()),
            MESSAGES_SEND_MESSAGE
        );
        assert_eq!(i32::from_le_bytes(request[4..8].try_into().unwrap()), 0);
        assert_eq!(
            u32::from_le_bytes(request[8..12].try_into().unwrap()),
            INPUT_PEER_USER
        );
        assert_eq!(i64::from_le_bytes(request[12..20].try_into().unwrap()), 7);
        assert_eq!(log_out_request(), AUTH_LOG_OUT.to_le_bytes().to_vec());
        assert_eq!(Peer::parse("channel:5:6").unwrap().label(), "channel:5:6");
        assert!(Peer::parse("user:1").is_err());
        assert_eq!(Peer::parse("self").unwrap(), Peer::SelfPeer);
    }

    #[test]
    fn parses_dialogs_with_titles_and_hashes() {
        let mut writer = TlWriter::new(256);
        writer.write_u32(0x15ba_6c40).unwrap();
        writer.write_u32(0x1cb5_c415).unwrap();
        writer.write_i32(1).unwrap();
        writer.write_u32(0xd58a_08c6).unwrap();
        writer.write_i32(0).unwrap();
        peer_user(&mut writer, 42);
        writer.write_i32(9).unwrap();
        writer.write_i32(0).unwrap();
        writer.write_i32(0).unwrap();
        writer.write_i32(3).unwrap();
        writer.write_i32(0).unwrap();
        writer.write_i32(0).unwrap();
        writer.write_u32(0x9962_2c0c).unwrap();
        writer.write_i32(0).unwrap();
        writer.write_u32(0x1cb5_c415).unwrap();
        writer.write_i32(0).unwrap();
        writer.write_u32(0x1cb5_c415).unwrap();
        writer.write_i32(0).unwrap();
        writer.write_u32(0x1cb5_c415).unwrap();
        writer.write_i32(1).unwrap();
        write_user(&mut writer, 42, 777, "Ada");
        let body = writer.into_vec();
        let dialogs = parse_dialogs(&body).expect("dialogs");
        assert_eq!(dialogs.len(), 1);
        assert_eq!(dialogs[0].title, "Ada Peer");
        assert_eq!(
            dialogs[0].peer,
            Peer::User {
                id: 42,
                access_hash: 777
            }
        );
        assert_eq!(dialogs[0].top_message, 9);
        assert_eq!(dialogs[0].unread_count, 3);
    }

    #[test]
    fn builds_and_parses_the_update_state() {
        assert_eq!(
            get_state_request(),
            UPDATES_GET_STATE.to_le_bytes().to_vec()
        );
        let request = get_difference_request(7, 3, 1_700_000_000).expect("difference");
        assert_eq!(
            u32::from_le_bytes(request[..4].try_into().unwrap()),
            UPDATES_GET_DIFFERENCE
        );
        assert_eq!(i32::from_le_bytes(request[8..12].try_into().unwrap()), 7);
        let mut writer = TlWriter::new(64);
        writer.write_u32(0xa56c_2a3e).unwrap();
        writer.write_i32(8).unwrap();
        writer.write_i32(3).unwrap();
        writer.write_i32(1_700_000_001).unwrap();
        writer.write_i32(1).unwrap();
        writer.write_i32(0).unwrap();
        let state = parse_state(&writer.into_vec()).expect("state");
        assert_eq!(state, (8, 3, 1_700_000_001));
    }

    #[test]
    fn parses_an_empty_difference_as_caught_up() {
        let mut writer = TlWriter::new(12);
        writer.write_u32(0x5d75_a138).unwrap();
        writer.write_i32(1_700_000_001).unwrap();
        writer.write_i32(7).unwrap();
        let difference = parse_difference(&writer.into_vec()).expect("empty difference");
        assert!(difference.complete);
        assert!(difference.messages.is_empty());
        assert_eq!(difference.state, None);
        assert_eq!(difference.empty_date, Some(1_700_000_001));
    }

    #[test]
    fn parses_a_difference_with_one_message() {
        let mut writer = TlWriter::new(256);
        writer.write_u32(0x00f4_9ca0).unwrap();
        writer.write_u32(0x1cb5_c415).unwrap();
        writer.write_i32(1).unwrap();
        writer.write_u32(0x9434_5242).unwrap();
        writer.write_i32(0).unwrap();
        writer.write_i32(0).unwrap();
        writer.write_i32(21).unwrap();
        peer_user(&mut writer, 42);
        writer.write_i32(1_700_000_000).unwrap();
        writer.write_str("from the difference").unwrap();
        writer.write_u32(0x1cb5_c415).unwrap();
        writer.write_i32(0).unwrap();
        writer.write_u32(0x1cb5_c415).unwrap();
        writer.write_i32(0).unwrap();
        writer.write_u32(0x1cb5_c415).unwrap();
        writer.write_i32(0).unwrap();
        writer.write_u32(0x1cb5_c415).unwrap();
        writer.write_i32(0).unwrap();
        writer.write_u32(0xa56c_2a3e).unwrap();
        writer.write_i32(9).unwrap();
        writer.write_i32(0).unwrap();
        writer.write_i32(1_700_000_002).unwrap();
        writer.write_i32(2).unwrap();
        writer.write_i32(0).unwrap();
        let difference = parse_difference(&writer.into_vec()).expect("difference");
        assert!(difference.complete);
        assert_eq!(difference.messages.len(), 1);
        assert_eq!(difference.messages[0].text, "from the difference");
        assert_eq!(difference.state, Some((9, 0, 1_700_000_002)));
    }

    #[test]
    fn parses_a_new_message_update() {
        let mut writer = TlWriter::new(128);
        writer.write_u32(0x1f2b_0afd).unwrap();
        writer.write_u32(0x95ef_6f2b).unwrap();
        writer.write_i32(2).unwrap();
        writer.write_i32(0).unwrap();
        writer.write_i32(11).unwrap();
        peer_user(&mut writer, 42);
        writer.write_i32(1_700_000_000).unwrap();
        writer.write_str("hi there").unwrap();
        writer.write_i32(5).unwrap();
        writer.write_i32(1).unwrap();
        let body = writer.into_vec();
        let message = parse_new_message(&body).expect("update").expect("message");
        assert_eq!(message.id, 11);
        assert!(message.out);
        assert_eq!(message.text, "hi there");
        assert_eq!(
            message.peer,
            Peer::User {
                id: 42,
                access_hash: 0
            }
        );
    }
}
