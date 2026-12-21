use mtcore_schema::{DecodeLimits, FieldType, Schema, SchemaError, Value};

const SCHEMA: &str = include_str!("../../../schemas/tl-schema.json");

fn schema() -> Schema {
    Schema::parse(SCHEMA).expect("schema")
}

#[test]
fn loads_the_vendored_schema() {
    let schema = schema();
    assert!(schema.len() >= 2300);
    let dc_option = schema.by_name("dcOption").expect("dcOption");
    assert_eq!(dc_option.id, 0x18b7_a10d);
    assert_eq!(dc_option.kind, "DcOption");
    assert!(schema.by_name("config").is_some());
    assert!(schema.by_name("auth.sendCode").is_some());
    assert!(schema.by_name("messages.sendMessage").is_some());
    assert!(schema.by_id(0x0516_2463).is_none());
}

#[test]
fn resolves_flag_and_vector_params() {
    let schema = schema();
    let dc_option = schema.by_name("dcOption").expect("dcOption");
    let flags = dc_option
        .params
        .iter()
        .find(|param| param.is_flags)
        .expect("flags");
    assert_eq!(flags.name, "flags");
    let media_only = dc_option
        .params
        .iter()
        .find(|param| param.name == "media_only")
        .expect("media_only");
    assert_eq!(media_only.field_type, mtcore_schema::FieldType::True);
    assert_eq!(
        media_only.condition.as_ref().map(|value| value.bit),
        Some(1)
    );
    let config = schema.by_name("config").expect("config");
    let dc_options = config
        .params
        .iter()
        .find(|param| param.name == "dc_options")
        .expect("dc_options");
    assert_eq!(
        dc_options.field_type,
        mtcore_schema::FieldType::Vector(Box::new(mtcore_schema::FieldType::Named(
            "DcOption".to_string()
        )))
    );
}

fn dc_option(id: i32, ip: &str, port: i32, flags: i32) -> Vec<u8> {
    let mut output = Vec::new();
    output.extend_from_slice(&0x18b7_a10du32.to_le_bytes());
    output.extend_from_slice(&flags.to_le_bytes());
    output.extend_from_slice(&id.to_le_bytes());
    let length = ip.len() as u8;
    output.push(length);
    output.extend_from_slice(ip.as_bytes());
    while output.len() % 4 != 0 {
        output.push(0);
    }
    output.extend_from_slice(&port.to_le_bytes());
    output
}

#[test]
fn decodes_dc_options_from_a_config_vector() {
    let schema = schema();
    let first = dc_option(2, "149.154.167.40", 443, 0);
    let second = dc_option(4, "149.154.167.51", 80, 0b10);
    let mut body = Vec::new();
    body.extend_from_slice(&0x1cb5_c415u32.to_le_bytes());
    body.extend_from_slice(&2u32.to_le_bytes());
    body.extend_from_slice(&first);
    body.extend_from_slice(&second);
    let vector = {
        let mut wrapper = Vec::new();
        wrapper.extend_from_slice(&0x1cb5_c415u32.to_le_bytes());
        wrapper.extend_from_slice(&2u32.to_le_bytes());
        wrapper.extend_from_slice(&first);
        wrapper.extend_from_slice(&second);
        wrapper
    };
    let field_type = FieldType::Vector(Box::new(FieldType::Named("DcOption".to_string())));
    let value = schema.decode_as(&field_type, &vector).expect("vector");
    let Value::Vector(items) = value else {
        panic!("expected vector");
    };
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].object_name(), Some("dcOption"));
    assert_eq!(items[0].field("id").and_then(Value::as_int), Some(2));
    assert_eq!(
        items[0].field("ip_address").and_then(Value::as_str),
        Some("149.154.167.40")
    );
    assert_eq!(items[0].field("port").and_then(Value::as_int), Some(443));
    assert_eq!(
        items[1].field("media_only").and_then(Value::as_bool),
        Some(true)
    );
    assert!(items[0].field("media_only").is_none());
    let _ = body;
}

fn updates_with_pts(pts: i32, pts_count: i32) -> Vec<u8> {
    let mut update = Vec::new();
    update.extend_from_slice(&0x1f2b_0afdu32.to_le_bytes());
    update.extend_from_slice(&0x90a6_ca84u32.to_le_bytes());
    update.extend_from_slice(&0i32.to_le_bytes());
    update.extend_from_slice(&7i32.to_le_bytes());
    update.extend_from_slice(&pts.to_le_bytes());
    update.extend_from_slice(&pts_count.to_le_bytes());
    let mut body = Vec::new();
    body.extend_from_slice(&0x74ae_4240u32.to_le_bytes());
    body.extend_from_slice(&0x1cb5_c415u32.to_le_bytes());
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&update);
    for _ in 0..2 {
        body.extend_from_slice(&0x1cb5_c415u32.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
    }
    body.extend_from_slice(&1_783_000_000i32.to_le_bytes());
    body.extend_from_slice(&5i32.to_le_bytes());
    body
}

#[test]
fn decodes_update_pts_fields() {
    let schema = schema();
    let value = schema.decode(&updates_with_pts(41, 1)).expect("updates");
    assert_eq!(value.object_name(), Some("updates"));
    let updates = value
        .field("updates")
        .and_then(Value::as_vector)
        .expect("updates");
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].object_name(), Some("updateNewMessage"));
    assert_eq!(updates[0].field("pts").and_then(Value::as_int), Some(41));
    assert_eq!(
        updates[0].field("pts_count").and_then(Value::as_int),
        Some(1)
    );
    assert_eq!(
        value.field("date").and_then(Value::as_int),
        Some(1_783_000_000)
    );
    assert_eq!(value.field("seq").and_then(Value::as_int), Some(5));
}

#[test]
fn derives_limits_from_resource_limits() {
    let limits = mtcore_types::ResourceLimits {
        max_decode_depth: 6,
        max_vector_items: 4,
        max_frame_bytes: 32,
        ..mtcore_types::ResourceLimits::default()
    };
    let decode = DecodeLimits::from_resource_limits(&limits);
    assert_eq!(decode.max_depth, 6);
    assert_eq!(decode.max_items, 4);
    assert_eq!(decode.max_value_bytes, 32);
}

#[test]
fn rejects_unknown_constructors_and_limits() {
    let schema = schema();
    assert_eq!(
        schema.decode(&[0xde, 0xad, 0xbe, 0xef]),
        Err(SchemaError::UnknownConstructor(0xefbe_adde))
    );
    assert_eq!(schema.decode(&[0x63, 0x24]), Err(SchemaError::Truncated));
    let limits = DecodeLimits {
        max_items: 0,
        ..Default::default()
    };
    assert_eq!(
        schema.decode_with(&updates_with_pts(1, 1), limits),
        Err(SchemaError::LimitExceeded)
    );
    let mut truncated = updates_with_pts(1, 1);
    truncated.truncate(20);
    assert!(schema.decode(&truncated).is_err());
}
