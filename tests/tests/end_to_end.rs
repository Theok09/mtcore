use mtcore_client::media::{MediaScheduler, UploadPlan};
use mtcore_client::{Config, parse_config};
use mtcore_client::{UpdateState, summarize_difference};
use mtcore_crypto::{SeededRandom, SystemRandom};
use mtcore_protocol::{AuthKey, Session, SessionState, flood_wait_seconds};
use mtcore_schema::fixture::encode_fixture_with;
use mtcore_schema::{Schema, Value};
use mtcore_storage::{StoredSession, open, seal};

fn write_padded(output: &mut Vec<u8>, value: &[u8]) {
    output.push(value.len() as u8);
    output.extend_from_slice(value);
    while output.len() % 4 != 0 {
        output.push(0);
    }
}

fn dc_option(id: i32, ip: &str, port: i32, flags: i32) -> Vec<u8> {
    let mut output = Vec::new();
    output.extend_from_slice(&mtcore_protocol::generated::ids::DC_OPTION.to_le_bytes());
    output.extend_from_slice(&flags.to_le_bytes());
    output.extend_from_slice(&id.to_le_bytes());
    write_padded(&mut output, ip.as_bytes());
    output.extend_from_slice(&port.to_le_bytes());
    output
}

fn dc_options(options: &[Vec<u8>]) -> Vec<u8> {
    let mut output = Vec::new();
    output.extend_from_slice(&0x1cb5_c415u32.to_le_bytes());
    output.extend_from_slice(&(options.len() as u32).to_le_bytes());
    for option in options {
        output.extend_from_slice(option);
    }
    output
}

#[test]
fn decodes_a_config_and_picks_a_primary_data_centre() {
    let schema = Schema::embedded().expect("schema");
    let options = dc_options(&[
        dc_option(2, "149.154.167.40", 443, 0),
        dc_option(2, "149.154.167.41", 443, 0b10),
        dc_option(4, "149.154.167.51", 80, 0),
    ]);
    let this_dc = 2i32.to_le_bytes();
    let webfile = 4i32.to_le_bytes();
    let body = encode_fixture_with(
        schema,
        "config",
        &[
            ("this_dc", &this_dc),
            ("webfile_dc_id", &webfile),
            ("dc_options", &options),
        ],
    )
    .expect("fixture");
    let config = parse_config(&body).expect("config");
    assert_eq!(config.this_dc, 2);
    assert_eq!(config.webfile_dc_id, 4);
    assert_eq!(
        config.dc(2).map(|option| option.endpoint()),
        Some("149.154.167.40:443".to_string())
    );
    assert_eq!(config.dc(4).map(|option| option.port), Some(80));
    assert!(config.dc(3).is_none());
    assert!(Config::from_value(&Value::Int(1)).is_err());
}

#[test]
fn summarizes_an_update_difference() {
    let schema = Schema::embedded().expect("schema");
    let mut update = Vec::new();
    update.extend_from_slice(&0xa20d_b0e5u32.to_le_bytes());
    update.extend_from_slice(&0x1cb5_c415u32.to_le_bytes());
    update.extend_from_slice(&1u32.to_le_bytes());
    update.extend_from_slice(&77i32.to_le_bytes());
    update.extend_from_slice(&41i32.to_le_bytes());
    update.extend_from_slice(&1i32.to_le_bytes());
    let mut body = Vec::new();
    body.extend_from_slice(&0xb78f_ca40u32.to_le_bytes());
    body.extend_from_slice(&0i32.to_le_bytes());
    for _ in 0..2 {
        body.extend_from_slice(&0x1cb5_c415u32.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
    }
    body.extend_from_slice(&0x1cb5_c415u32.to_le_bytes());
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&update);
    for _ in 0..2 {
        body.extend_from_slice(&0x1cb5_c415u32.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
    }
    body.extend_from_slice(&0xa56c_2a3eu32.to_le_bytes());
    for value in [41i32, 1, 1_783_000_000, 6, 2] {
        body.extend_from_slice(&value.to_le_bytes());
    }
    let summary = summarize_difference(schema, &body).expect("summary");
    assert_eq!(summary.state.pts, 41);
    assert_eq!(summary.update_pts, vec![41]);
    assert_eq!(
        summary.update_kinds,
        vec!["updateDeleteMessages".to_string()]
    );
    assert!(!summary.is_empty());
    let state = UpdateState {
        pts: summary.state.pts,
        ..UpdateState::default()
    };
    assert_eq!(state.pts, 41);
}

#[test]
fn seals_and_reopens_a_session_blob() {
    let auth_key = AuthKey::new([5u8; 256]);
    let stored = StoredSession {
        auth_key: auth_key.clone(),
        session: SessionState {
            session_id: 21,
            salt: 55,
            seq_no: 4,
            last_msg_id: 1_783_000_000_000_000_000,
        },
        dc: 2,
        server_time: 1_783_000_000,
    };
    let mut random = SystemRandom::new();
    let blob = seal(b"integration secret", &stored, &mut random).expect("seal");
    let opened = open(b"integration secret", &blob).expect("open");
    assert_eq!(opened, stored);
    assert!(open(b"wrong secret", &blob).is_err());
    let session =
        Session::with_state(std::sync::Arc::new(opened.auth_key), opened.session).expect("resume");
    assert_eq!(session.session_id(), 21);
    assert_eq!(session.salt(), 55);
    assert_eq!(session.state().seq_no, 4);
}

#[test]
fn encodes_requests_that_carry_the_authorization_key() {
    let auth_key = AuthKey::new([6u8; 256]);
    let mut session = Session::new(auth_key.clone(), 9, 12).expect("session");
    let mut random = SeededRandom::from_seed([1u8; 32]);
    let (payload, request_id) = session
        .encode_single(&[1, 2, 3, 4], true, 1_783_000_000, &mut random)
        .expect("encode");
    assert_eq!(&payload[..8], &auth_key.id().to_le_bytes());
    assert_eq!(request_id % 4, 0);
    assert_eq!(payload.len() % 4, 0);
    let state = session.state();
    assert!(state.last_msg_id >= request_id);
    assert_eq!(state.salt, 12);
}

#[test]
fn plans_media_uploads_in_order() {
    let data = vec![7u8; 1_500_000];
    let plan = UploadPlan::big(99, data.len()).expect("plan");
    let mut scheduler = MediaScheduler::new(plan, &data).expect("scheduler");
    let mut parts = Vec::new();
    while let Some(request) = scheduler.next_request() {
        parts.push(request.part);
        scheduler.acknowledge(request.part, true).expect("ack");
    }
    assert_eq!(parts, vec![0, 1, 2]);
    assert!(scheduler.is_complete());
    assert_eq!(plan.total_parts, 3);
    assert_eq!(
        plan.part_range(2, data.len())
            .map(|(start, end)| end - start),
        Some(1_500_000 - 2 * 512 * 1024)
    );
}

#[test]
fn parses_flood_waits_from_rpc_errors() {
    assert_eq!(flood_wait_seconds("FLOOD_WAIT_17"), Some(17));
    assert_eq!(flood_wait_seconds("FLOOD_WAIT_X"), None);
}
