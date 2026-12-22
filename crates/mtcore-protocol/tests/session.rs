mod support;

use mtcore_crypto::{ige_decrypt, ige_encrypt, sha256};
use mtcore_protocol::Body;
use mtcore_protocol::parallel::WorkerPool;
use mtcore_protocol::{AuthKey, Incoming, Message, Session, SessionError, SessionState};
use support::hex;

const AUTH_KEY: &str = "8E1081A1B5CA1B399A9A9D7E08BB9A9182AB634F8C03F2A49F944E2F944A9C71EDBA61A32A70D3DADEB33752AE515B16B2D8E75039C40EBE18136775C3727372A8DF486606D671FD63842DF0A44ACC31E68B7B1EC6A731A1DC5C748F0CB46AC00FDE363F0520B51D9B59EAE519EA511A8E8591FC7010DF0B07CDBAB04013DD85172CB54555DC5C982EA0A5DCF4411E798D338B823161FD8C93100B7A426186B4C16F9113521081C8D2075872F4A0CF238034843DC01F2C26828721A2E2FFD93A9B0142B8DF6355C43D9AEF5B448F1CC0D84E0E72A7FF494D4CC3B1650050DDEC5DC321ADA68E420F45098280CEAB58A1CBFAA60FFF3218E56B4741143AC5A6F0";
const SESSION_ID: i64 = 7_346_000_111_222_333_444;
const SALT: i64 = 1_222_333_444_555_666_777;

fn auth_key() -> AuthKey {
    AuthKey::from_slice(&hex(AUTH_KEY)).expect("auth key")
}

fn session() -> Session {
    Session::new(auth_key(), SESSION_ID, SALT).expect("session")
}

struct ServerEncoder {
    auth_key: AuthKey,
    salt: i64,
    session_id: i64,
    msg_id: i64,
}

impl ServerEncoder {
    fn new(salt: i64) -> Self {
        Self {
            auth_key: auth_key(),
            salt,
            session_id: SESSION_ID,
            msg_id: 1_783_001_185_000_000_001,
        }
    }

    fn next_msg_id(&mut self) -> i64 {
        self.msg_id += 4;
        self.msg_id
    }

    fn seal(&mut self, seq_no: i32, body: &[u8]) -> Vec<u8> {
        let msg_id = self.next_msg_id();
        self.seal_with_id(msg_id, seq_no, body)
    }

    fn seal_with_id(&self, msg_id: i64, seq_no: i32, body: &[u8]) -> Vec<u8> {
        let base = 32 + body.len();
        let padding = 12 + (16 - (base + 12) % 16) % 16;
        let mut plaintext = Vec::new();
        plaintext.extend_from_slice(&self.salt.to_le_bytes());
        plaintext.extend_from_slice(&self.session_id.to_le_bytes());
        plaintext.extend_from_slice(&msg_id.to_le_bytes());
        plaintext.extend_from_slice(&seq_no.to_le_bytes());
        plaintext.extend_from_slice(&(body.len() as i32).to_le_bytes());
        plaintext.extend_from_slice(body);
        plaintext.extend(std::iter::repeat_n(0x42u8, padding));
        let mut key_input = Vec::new();
        key_input.extend_from_slice(&self.auth_key.as_bytes()[96..128]);
        key_input.extend_from_slice(&plaintext);
        let msg_key: [u8; 16] = sha256(&key_input)[8..24].try_into().unwrap();
        let (key, iv) = message_keys(&self.auth_key, &msg_key, 8);
        ige_encrypt(&key, &iv, &mut plaintext).expect("encrypt");
        let mut payload = Vec::new();
        payload.extend_from_slice(&self.auth_key.id().to_le_bytes());
        payload.extend_from_slice(&msg_key);
        payload.extend_from_slice(&plaintext);
        payload
    }
}

fn message_keys(auth_key: &AuthKey, msg_key: &[u8], offset: usize) -> ([u8; 32], [u8; 32]) {
    let key = auth_key.as_bytes();
    let mut first_input = Vec::new();
    first_input.extend_from_slice(msg_key);
    first_input.extend_from_slice(&key[offset..offset + 36]);
    let first = sha256(&first_input);
    let mut second_input = Vec::new();
    second_input.extend_from_slice(&key[40 + offset..76 + offset]);
    second_input.extend_from_slice(msg_key);
    let second = sha256(&second_input);
    let mut aes_key = [0u8; 32];
    aes_key[..8].copy_from_slice(&first[..8]);
    aes_key[8..24].copy_from_slice(&second[8..24]);
    aes_key[24..].copy_from_slice(&first[24..32]);
    let mut aes_iv = [0u8; 32];
    aes_iv[..8].copy_from_slice(&second[..8]);
    aes_iv[8..24].copy_from_slice(&first[8..24]);
    aes_iv[24..].copy_from_slice(&second[24..32]);
    (aes_key, aes_iv)
}

fn read_tl_bytes(input: &[u8], position: &mut usize) -> Vec<u8> {
    let first = input[*position];
    let (header, length) = if first < 254 {
        (1usize, usize::from(first))
    } else {
        (
            4usize,
            usize::from(input[*position + 1])
                | usize::from(input[*position + 2]) << 8
                | usize::from(input[*position + 3]) << 16,
        )
    };
    let start = *position + header;
    let value = input[start..start + length].to_vec();
    *position = start + length + (4 - (header + length) % 4) % 4;
    value
}

fn tl_bytes(value: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    if value.len() < 254 {
        output.push(value.len() as u8);
    } else {
        output.push(254);
        output.push(value.len() as u8);
        output.push((value.len() >> 8) as u8);
        output.push((value.len() >> 16) as u8);
    }
    output.extend_from_slice(value);
    while output.len() % 4 != 0 {
        output.push(0);
    }
    output
}

fn rpc_result_body(request_id: i64, result: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0xf35c_6d01u32.to_le_bytes());
    body.extend_from_slice(&request_id.to_le_bytes());
    body.extend_from_slice(result);
    body
}

fn rpc_error_body(code: i32, message: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x2144_ca19u32.to_le_bytes());
    body.extend_from_slice(&code.to_le_bytes());
    body.extend_from_slice(&tl_bytes(message.as_bytes()));
    body
}

fn container_body(messages: &[(i64, i32, Vec<u8>)]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x73f1_f8dcu32.to_le_bytes());
    body.extend_from_slice(&0x1cb5_c415u32.to_le_bytes());
    body.extend_from_slice(&(messages.len() as u32).to_le_bytes());
    for (msg_id, seq_no, inner) in messages {
        body.extend_from_slice(&msg_id.to_le_bytes());
        body.extend_from_slice(&seq_no.to_le_bytes());
        body.extend_from_slice(&(inner.len() as i32).to_le_bytes());
        body.extend_from_slice(inner);
    }
    body
}

#[test]
fn client_payload_carries_a_verifiable_envelope() {
    let mut session = self::session();
    let mut random = support::ZeroRandom;
    let body = rpc_result_body(11, &[1, 2, 3, 4]);
    let payload = session
        .encode(&[Message::new(&body, true)], 1_783_001_185, &mut random)
        .expect("encode");
    assert_eq!(payload.len() % 4, 0);
    assert_eq!(&payload[..8], &auth_key().id().to_le_bytes());
    let msg_key = &payload[8..24];
    let mut plaintext = payload[24..].to_vec();
    assert_eq!(plaintext.len() % 16, 0);
    let (key, iv) = message_keys(&auth_key(), msg_key, 0);
    ige_decrypt(&key, &iv, &mut plaintext).expect("decrypt");
    let mut key_input = Vec::new();
    key_input.extend_from_slice(&auth_key().as_bytes()[88..120]);
    key_input.extend_from_slice(&plaintext);
    assert_eq!(&sha256(&key_input)[8..24], msg_key);
    let salt = i64::from_le_bytes(plaintext[..8].try_into().unwrap());
    let session_id = i64::from_le_bytes(plaintext[8..16].try_into().unwrap());
    let msg_id = i64::from_le_bytes(plaintext[16..24].try_into().unwrap());
    let seq_no = i32::from_le_bytes(plaintext[24..28].try_into().unwrap());
    let declared = i32::from_le_bytes(plaintext[28..32].try_into().unwrap());
    assert_eq!(salt, SALT);
    assert_eq!(session_id, SESSION_ID);
    assert_eq!(msg_id % 4, 0);
    assert_eq!(seq_no, 1);
    assert_eq!(declared as usize, body.len());
    assert_eq!(&plaintext[32..32 + body.len()], &body[..]);
    let padding = plaintext.len() - 32 - body.len();
    assert!((12..=1024).contains(&padding));
    assert_eq!(session.state().last_msg_id, msg_id);
}

#[test]
fn sequence_numbers_follow_content_relatedness() {
    let mut session = self::session();
    let mut random = support::ZeroRandom;
    for (content_related, expected) in [(true, 1), (true, 3), (false, 4), (true, 5)] {
        let payload = session
            .encode(
                &[Message::new(&[1, 2, 3, 4], content_related)],
                1_783_001_185,
                &mut random,
            )
            .expect("encode");
        let mut plaintext = payload[24..].to_vec();
        let msg_key = &payload[8..24];
        let (key, iv) = message_keys(&auth_key(), msg_key, 0);
        ige_decrypt(&key, &iv, &mut plaintext).expect("decrypt");
        assert_eq!(
            i32::from_le_bytes(plaintext[24..28].try_into().unwrap()),
            expected
        );
    }
}

#[test]
fn decodes_rpc_result_and_error() {
    let mut server = ServerEncoder::new(SALT);
    let mut session = self::session();
    let payload = server.seal(1, &rpc_result_body(42, &[9, 8, 7, 4]));
    assert_eq!(
        session.decode(&payload).expect("decode"),
        vec![Incoming::RpcResult {
            request_id: 42,
            body: Body::from_vec(vec![9, 8, 7, 4])
        }]
    );
    let payload = server.seal(3, &rpc_result_body(43, &rpc_error_body(400, "FLOOD_WAIT")));
    assert_eq!(
        session.decode(&payload).expect("decode"),
        vec![Incoming::RpcError {
            request_id: 43,
            code: 400,
            message: "FLOOD_WAIT".to_string()
        }]
    );
    assert_eq!(session.pending_ack_count(), 2);
}

#[test]
fn decodes_containers_and_salt_changes() {
    let mut server = ServerEncoder::new(SALT);
    let mut session = self::session();
    let inner_first = rpc_result_body(50, &[1, 2, 3, 4]);
    let inner_second = rpc_result_body(51, &[5, 6, 7, 8]);
    let container_id = server.msg_id + 48;
    let body = container_body(&[
        (server.msg_id + 4, 1, inner_first),
        (server.msg_id + 8, 3, inner_second),
    ]);
    let payload = server.seal_with_id(container_id, 5, &body);
    assert_eq!(
        session.decode(&payload).expect("decode"),
        vec![
            Incoming::RpcResult {
                request_id: 50,
                body: Body::from_vec(vec![1, 2, 3, 4])
            },
            Incoming::RpcResult {
                request_id: 51,
                body: Body::from_vec(vec![5, 6, 7, 8])
            }
        ]
    );
    let mut salt_body = Vec::new();
    let bad_id = server.msg_id;
    salt_body.extend_from_slice(&0xedab_447bu32.to_le_bytes());
    salt_body.extend_from_slice(&bad_id.to_le_bytes());
    salt_body.extend_from_slice(&1i32.to_le_bytes());
    salt_body.extend_from_slice(&48i32.to_le_bytes());
    salt_body.extend_from_slice(&(-99i64).to_le_bytes());
    let decoded = session.decode(&server.seal(1, &salt_body)).expect("decode");
    assert_eq!(
        decoded[0],
        Incoming::BadServerSalt {
            bad_message_id: bad_id,
            error_code: 48,
            new_salt: -99
        }
    );
    assert_eq!(session.salt(), -99);
}

#[test]
fn decodes_session_notices_acks_and_pings() {
    let mut server = ServerEncoder::new(SALT);
    let mut session = self::session();
    let mut new_session = Vec::new();
    let first_id = server.msg_id;
    new_session.extend_from_slice(&0x9ec2_0908u32.to_le_bytes());
    new_session.extend_from_slice(&first_id.to_le_bytes());
    new_session.extend_from_slice(&123_456_i64.to_le_bytes());
    new_session.extend_from_slice(&777i64.to_le_bytes());
    assert_eq!(
        session
            .decode(&server.seal(1, &new_session))
            .expect("decode"),
        vec![Incoming::NewSession {
            first_message_id: first_id,
            unique_id: 123_456,
            salt: 777
        }]
    );
    assert_eq!(session.salt(), 777);
    let mut ack = Vec::new();
    ack.extend_from_slice(&0x62d6_b459u32.to_le_bytes());
    ack.extend_from_slice(&0x1cb5_c415u32.to_le_bytes());
    ack.extend_from_slice(&2u32.to_le_bytes());
    ack.extend_from_slice(&11i64.to_le_bytes());
    ack.extend_from_slice(&19i64.to_le_bytes());
    assert_eq!(
        session.decode(&server.seal(2, &ack)).expect("decode"),
        vec![Incoming::Acknowledged {
            message_ids: vec![11, 19]
        }]
    );
    let mut pong = Vec::new();
    let pong_reply_to = server.msg_id;
    pong.extend_from_slice(&0x3477_73c5u32.to_le_bytes());
    pong.extend_from_slice(&pong_reply_to.to_le_bytes());
    pong.extend_from_slice(&555i64.to_le_bytes());
    assert_eq!(
        session.decode(&server.seal(3, &pong)).expect("decode"),
        vec![Incoming::Pong {
            ping_id: 555,
            message_id: pong_reply_to
        }]
    );
    let mut ping = Vec::new();
    let ping_message_id = server.msg_id + 4;
    ping.extend_from_slice(&0x7abe_77ecu32.to_le_bytes());
    ping.extend_from_slice(&999i64.to_le_bytes());
    assert_eq!(
        session.decode(&server.seal(4, &ping)).expect("decode"),
        vec![Incoming::Ping {
            ping_id: 999,
            message_id: ping_message_id
        }]
    );
    let mut salt_response = Vec::new();
    salt_response.extend_from_slice(&0xae50_0895u32.to_le_bytes());
    salt_response.extend_from_slice(&321i64.to_le_bytes());
    salt_response.extend_from_slice(&1_783_001_185i32.to_le_bytes());
    salt_response.extend_from_slice(&0x1cb5_c415u32.to_le_bytes());
    salt_response.extend_from_slice(&1u32.to_le_bytes());
    salt_response.extend_from_slice(&0x0949_d9dcu32.to_le_bytes());
    salt_response.extend_from_slice(&1_783_001_000i32.to_le_bytes());
    salt_response.extend_from_slice(&1_783_003_000i32.to_le_bytes());
    salt_response.extend_from_slice(&4242i64.to_le_bytes());
    let decoded = session
        .decode(&server.seal(5, &salt_response))
        .expect("decode");
    let Incoming::FutureSalts {
        request_id,
        now,
        salts,
    } = &decoded[0]
    else {
        panic!("expected future salts, got {:?}", decoded);
    };
    assert_eq!(*request_id, 321);
    assert_eq!(*now, 1_783_001_185);
    assert_eq!(salts.len(), 1);
    assert_eq!(salts[0].salt, 4242);
    assert_eq!(salts[0].valid_since, 1_783_001_000);
}

#[test]
fn updates_are_forwarded_verbatim() {
    let mut server = ServerEncoder::new(SALT);
    let mut session = self::session();
    let mut updates = Vec::new();
    updates.extend_from_slice(&0x74ae_4240u32.to_le_bytes());
    updates.extend_from_slice(&0x1cb5_c415u32.to_le_bytes());
    updates.extend_from_slice(&0u32.to_le_bytes());
    updates.extend_from_slice(&0x1cb5_c415u32.to_le_bytes());
    updates.extend_from_slice(&0u32.to_le_bytes());
    updates.extend_from_slice(&0x1cb5_c415u32.to_le_bytes());
    updates.extend_from_slice(&0u32.to_le_bytes());
    updates.extend_from_slice(&1_783_001_000i32.to_le_bytes());
    updates.extend_from_slice(&5i32.to_le_bytes());
    assert_eq!(
        session.decode(&server.seal(1, &updates)).expect("decode"),
        vec![Incoming::Update {
            body: Body::from_vec(updates.clone())
        }]
    );
    assert_eq!(session.pending_ack_count(), 1);
}

#[test]
fn rejects_replays_foreign_sessions_and_tampering() {
    let mut server = ServerEncoder::new(SALT);
    let mut session = self::session();
    let payload = server.seal(1, &rpc_result_body(60, &[1, 2, 3, 4]));
    assert_eq!(session.decode(&payload).expect("decode").len(), 1);
    assert!(session.decode(&payload).expect("replay").is_empty());
    let mut tampered = payload.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x80;
    assert_eq!(
        session.decode(&tampered),
        Err(SessionError::InvalidMessageKey)
    );
    let mut foreign = payload.clone();
    foreign[..8].copy_from_slice(&0i64.to_le_bytes());
    assert_eq!(session.decode(&foreign), Err(SessionError::WrongKey));
    let other_payload = server.seal(1, &rpc_result_body(61, &[1, 2, 3, 4]));
    let mut other_session = Session::new(auth_key(), SESSION_ID + 1, SALT).expect("session");
    assert_eq!(
        other_session.decode(&other_payload),
        Err(SessionError::ForeignSession)
    );
    assert_eq!(
        session.decode(&other_payload[..20]),
        Err(SessionError::Truncated)
    );
}

#[test]
fn pending_acks_are_piggybacked_onto_the_next_payload() {
    let mut server = ServerEncoder::new(SALT);
    let mut session = self::session();
    let payload = server.seal(1, &rpc_result_body(70, &[1, 2, 3, 4]));
    session.decode(&payload).expect("decode");
    assert_eq!(session.pending_ack_count(), 1);
    let mut random = support::ZeroRandom;
    let request = rpc_result_body(71, &[4, 3, 2, 1]);
    let outgoing = session
        .encode(&[Message::new(&request, true)], 1_783_001_186, &mut random)
        .expect("encode");
    let mut plaintext = outgoing[24..].to_vec();
    let msg_key = &outgoing[8..24];
    let (key, iv) = message_keys(&auth_key(), msg_key, 0);
    ige_decrypt(&key, &iv, &mut plaintext).expect("decrypt");
    let declared = i32::from_le_bytes(plaintext[28..32].try_into().unwrap()) as usize;
    let container = &plaintext[32..32 + declared];
    assert_eq!(
        u32::from_le_bytes(container[..4].try_into().unwrap()),
        0x73f1_f8dc
    );
    assert_eq!(u32::from_le_bytes(container[4..8].try_into().unwrap()), 2);
    assert_eq!(session.pending_ack_count(), 0);
}

#[test]
fn session_state_roundtrips() {
    let mut session = self::session();
    let mut random = support::ZeroRandom;
    session
        .encode(
            &[Message::new(&[1, 2, 3, 4], true)],
            1_783_001_185,
            &mut random,
        )
        .expect("encode");
    let state = session.state();
    let restored = Session::with_state(std::sync::Arc::new(auth_key()), state).expect("restore");
    assert_eq!(restored.state(), state);
    assert_eq!(state.seq_no, 1);
    assert_eq!(
        SessionState::from_bytes(&state.to_bytes()).expect("state"),
        state
    );
    assert!(matches!(
        Session::new(auth_key(), 0, SALT),
        Err(SessionError::InvalidConfiguration)
    ));
}

#[test]
fn message_id_is_strictly_increasing() {
    let mut session = self::session();
    let mut previous = 0;
    for _ in 0..8 {
        let current = session.next_message_id(1_783_001_185);
        assert!(current > previous);
        assert_eq!(current % 4, 0);
        previous = current;
    }
    let later = session.next_message_id(1_783_001_186);
    assert!(later > previous);
    let mut server = ServerEncoder::new(SALT);
    session
        .decode(&server.seal(1, &rpc_result_body(1, &[1, 2, 3, 4])))
        .expect("decode");
    let after_server = session.next_message_id(1_783_001_186);
    assert_eq!(after_server % 4, 0);
    assert!(after_server > later);
}

#[test]
fn tl_bytes_helper_matches_wire_padding() {
    assert_eq!(tl_bytes(&[1, 2, 3]), vec![3, 1, 2, 3]);
    assert_eq!(tl_bytes(&[0u8; 256]).len(), 260);
    let mut position = 0;
    assert_eq!(
        read_tl_bytes(&tl_bytes(&[0u8; 256]), &mut position),
        vec![0u8; 256]
    );
    assert_eq!(position, 260);
}

#[test]
fn rotates_to_the_newest_valid_future_salt() {
    use mtcore_protocol::{FutureSalt, Session};
    let auth_key = AuthKey::new([0x31; 256]);
    let mut session = Session::new(auth_key, 5, 100).expect("session");
    session.set_future_salts(&[
        FutureSalt {
            valid_since: 200,
            valid_until: 400,
            salt: 201,
        },
        FutureSalt {
            valid_since: 300,
            valid_until: 500,
            salt: 301,
        },
        FutureSalt {
            valid_since: 600,
            valid_until: 700,
            salt: 601,
        },
    ]);
    assert_eq!(session.future_salt_count(), 3);
    assert!(!session.rotate_salt(150));
    assert_eq!(session.salt(), 100);
    assert!(session.rotate_salt(350));
    assert_eq!(session.salt(), 301);
    assert!(!session.rotate_salt(350));
    assert!(session.rotate_salt(650));
    assert_eq!(session.salt(), 601);
    assert!(!session.rotate_salt(900));
    assert_eq!(session.salt(), 601);
}

#[test]
fn the_outbox_recycles_buffers_without_losing_resend() {
    let mut random = mtcore_crypto::SeededRandom::from_seed([4u8; 32]);
    let mut session = Session::new(auth_key(), 5, 7).expect("session");
    let mut frame = Vec::new();
    let mut ids = Vec::new();
    for _ in 0..72 {
        let id = session
            .seal_into(&mut frame, b"payload", true, 1_783_000_000, &mut random)
            .expect("seal");
        ids.push(id);
    }
    assert_eq!(session.outbox_len(), 64);
    let newest = ids.last().copied().unwrap_or_default();
    assert!(session.body_of(newest).is_some());
    let oldest = ids.first().copied().unwrap_or_default();
    assert!(session.body_of(oldest).is_none());
    let resent = session
        .resend(newest, &mut random)
        .expect("resend")
        .expect("payload");
    assert_eq!(&resent[..8], &session.auth_key().id().to_le_bytes());
}

#[test]
fn parallel_decoding_matches_serial_decoding() {
    let auth_key = auth_key();
    let mut encoder = ServerEncoder::new(0);
    let frames: Vec<Vec<u8>> = (0..32)
        .map(|index| encoder.seal(0, &[index as u8; 64]))
        .collect();
    let borrowed: Vec<&[u8]> = frames.iter().map(|frame| frame.as_slice()).collect();
    let mut serial = Session::new(auth_key.clone(), SESSION_ID, SALT).expect("serial");
    let mut serial_items = Vec::new();
    for frame in &borrowed {
        let mut items = Vec::new();
        serial.decode_into(frame, &mut items).expect("decode");
        serial_items.extend(items);
    }
    let mut parallel = Session::new(auth_key.clone(), SESSION_ID, SALT).expect("parallel");
    let mut parallel_items = Vec::new();
    parallel
        .decode_frames_parallel(&borrowed, 4, &mut parallel_items)
        .expect("parallel decode");
    assert_eq!(parallel_items.len(), serial_items.len());
    assert_eq!(parallel_items.len(), 32);
    assert_eq!(parallel_items, serial_items);
}

#[test]
fn parallel_decoding_rejects_a_tampered_frame() {
    let auth_key = auth_key();
    let mut encoder = ServerEncoder::new(0);
    let mut frames: Vec<Vec<u8>> = (0..8)
        .map(|index| encoder.seal(0, &[index as u8; 32]))
        .collect();
    if let Some(last) = frames.last_mut() {
        if let Some(byte) = last.last_mut() {
            *byte ^= 0xff;
        }
    }
    let borrowed: Vec<&[u8]> = frames.iter().map(|frame| frame.as_slice()).collect();
    let mut session = Session::new(auth_key, SESSION_ID, SALT).expect("session");
    let mut items = Vec::new();
    assert!(
        session
            .decode_frames_parallel(&borrowed, 2, &mut items)
            .is_err()
    );
}

#[test]
fn pooled_decoding_matches_serial_decoding() {
    let auth_key = auth_key();
    let mut encoder = ServerEncoder::new(0);
    let frames: Vec<Vec<u8>> = (0..48)
        .map(|index| encoder.seal(0, &[index as u8; 2048]))
        .collect();
    let borrowed: Vec<&[u8]> = frames.iter().map(|frame| frame.as_slice()).collect();
    let mut serial = Session::new(auth_key.clone(), SESSION_ID, SALT).expect("serial");
    let mut serial_items = Vec::new();
    for frame in &borrowed {
        let mut items = Vec::new();
        serial.decode_into(frame, &mut items).expect("decode");
        serial_items.extend(items);
    }
    let mut pool = WorkerPool::new(4);
    let mut pooled = Session::new(auth_key, SESSION_ID, SALT).expect("pooled");
    let mut pooled_items = Vec::new();
    let recycled = pooled
        .decode_frames_pooled(&mut pool, frames, &mut pooled_items)
        .expect("pooled decode");
    assert_eq!(recycled.len(), 48);
    assert_eq!(pooled_items, serial_items);
}

#[test]
fn pooled_decoding_rejects_a_tampered_frame() {
    let auth_key = auth_key();
    let mut encoder = ServerEncoder::new(0);
    let mut frames: Vec<Vec<u8>> = (0..16)
        .map(|index| encoder.seal(0, &[index as u8; 2048]))
        .collect();
    if let Some(first) = frames.first_mut() {
        if let Some(byte) = first.get_mut(80) {
            *byte ^= 0xff;
        }
    }
    let mut pool = WorkerPool::new(4);
    let mut session = Session::new(auth_key, SESSION_ID, SALT).expect("session");
    let mut items = Vec::new();
    assert!(
        session
            .decode_frames_pooled(&mut pool, frames, &mut items)
            .is_err()
    );
}

#[test]
fn a_rejected_frame_never_reaches_the_dispatcher() {
    let auth_key = auth_key();
    let mut encoder = ServerEncoder::new(0);
    let frame = encoder.seal(0, &[1u8; 64]);

    let mut wrong_key = frame.clone();
    if let Some(byte) = wrong_key.first_mut() {
        *byte ^= 0x01;
    }
    let mut wrong_mac = frame.clone();
    if let Some(byte) = wrong_mac.get_mut(10) {
        *byte ^= 0xff;
    }
    let mut truncated = frame.clone();
    truncated.truncate(frame.len() - 8);

    for (label, payload) in [
        ("wrong key id", wrong_key),
        ("wrong message key", wrong_mac),
        ("truncated frame", truncated),
    ] {
        let mut session = Session::new(auth_key.clone(), SESSION_ID, SALT).expect("session");
        let mut items = Vec::new();
        assert!(
            session.decode_into(&payload, &mut items).is_err(),
            "{label} was accepted"
        );
        assert!(items.is_empty(), "{label} reached the dispatcher");
        let mut items = Vec::new();
        assert!(
            session.decode_into(&[0u8; 4], &mut items).is_err(),
            "{label} left the session usable for a short frame"
        );
        assert!(items.is_empty());
    }
}

#[test]
fn a_frame_that_does_not_fit_the_budget_is_refused_not_allocated() {
    let auth_key = auth_key();
    let mut encoder = ServerEncoder::new(0);
    let frames: Vec<Vec<u8>> = (0..16)
        .map(|index| encoder.seal(0, &[index as u8; 2048]))
        .collect();
    let budget = mtcore_types::MemoryBudget::new(1);
    let buffers = std::sync::Arc::new(mtcore_protocol::BufferPool::with_budget(
        4096,
        16,
        Some(budget),
    ));
    let mut pool = WorkerPool::new(4);
    let mut session = Session::new(auth_key, SESSION_ID, SALT).expect("session");
    session.set_buffer_pool(buffers.clone());
    let mut items = Vec::new();
    let outcome = session.decode_frames_pooled(&mut pool, frames, &mut items);
    assert!(
        matches!(outcome, Err(mtcore_protocol::SessionError::MemoryExhausted)),
        "{outcome:?}"
    );
    assert!(items.is_empty());
    assert!(buffers.exhausted() > 0);
}

#[test]
fn every_flipped_message_key_byte_is_rejected() {
    let mut server = ServerEncoder::new(SALT);
    let payload = server.seal(1, &rpc_result_body(61, &[9, 9, 9, 9]));
    let mut session = self::session();
    assert_eq!(session.decode(&payload).expect("decode").len(), 1);
    let mut tampered = payload.clone();
    for index in 8..24 {
        let mut attempt = payload.clone();
        attempt[index] ^= 0x01;
        let mut fresh = self::session();
        assert_eq!(
            fresh.decode(&attempt),
            Err(SessionError::InvalidMessageKey),
            "byte {index} was accepted"
        );
    }
    tampered[8] ^= 0xff;
    let mut fresh = self::session();
    assert_eq!(
        fresh.decode(&tampered),
        Err(SessionError::InvalidMessageKey)
    );
}
