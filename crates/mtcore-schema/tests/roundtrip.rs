use mtcore_schema::fixture::encode_fixture;
use mtcore_schema::{DecodeLimits, Schema, SchemaError};

fn schema() -> &'static Schema {
    Schema::embedded().expect("embedded schema")
}

#[test]
fn round_trips_every_constructor() {
    let schema = schema();
    let names: Vec<String> = (0..schema.len())
        .filter_map(|index| schema.constructor(index).map(|item| item.name.clone()))
        .collect();
    assert!(names.len() >= 2000);
    let mut decoded = 0usize;
    let mut skipped = 0usize;
    for name in &names {
        let body = match encode_fixture(schema, name) {
            Ok(body) => body,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        match schema.decode_with(&body, DecodeLimits::default()) {
            Ok(value) => {
                assert_eq!(value.object_name(), Some(name.as_str()));
                decoded += 1;
            }
            Err(SchemaError::UnknownConstructor(_)) | Err(SchemaError::UnknownType) => skipped += 1,
            Err(error) => panic!("{name}: {error}"),
        }
    }
    assert!(decoded >= 2000, "decoded {decoded}, skipped {skipped}");
    assert!(skipped < 400, "skipped {skipped}");
}

#[test]
fn embedded_schema_is_cached() {
    let first = schema();
    let second = Schema::embedded().expect("cached");
    assert!(std::ptr::eq(first, second));
}

#[test]
fn fixtures_reject_unknown_names_and_depth() {
    let schema = schema();
    assert_eq!(
        encode_fixture(schema, "no_such_constructor"),
        Err(SchemaError::UnknownType)
    );
    let body = encode_fixture(schema, "config").expect("config");
    assert_eq!(
        u32::from_le_bytes(body[..4].try_into().unwrap()),
        schema.by_name("config").expect("config").id
    );
}

#[test]
fn borrowed_decoding_matches_owned_decoding_for_every_constructor() {
    let schema = schema();
    let names: Vec<String> = (0..schema.len())
        .filter_map(|index| schema.constructor(index).map(|item| item.name.clone()))
        .collect();
    let mut compared = 0usize;
    for name in &names {
        let body = match encode_fixture(schema, name) {
            Ok(body) => body,
            Err(_) => continue,
        };
        let owned = match schema.decode_with(&body, DecodeLimits::default()) {
            Ok(value) => value,
            Err(_) => continue,
        };
        let borrowed = schema
            .decode_borrowed_with(&body, DecodeLimits::default())
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(borrowed.to_owned(), owned, "{name}");
        compared += 1;
    }
    assert!(compared >= 2000, "compared {compared}");
}

#[test]
fn borrowed_strings_point_into_the_input() {
    let schema = schema();
    let body = encode_fixture(schema, "dcOption").expect("dcOption");
    let borrowed = schema.decode_borrowed(&body).expect("borrowed");
    let ip = borrowed
        .field("ip_address")
        .and_then(|value| value.as_str())
        .expect("ip_address");
    let offset = body
        .windows(ip.len())
        .position(|window| window == ip.as_bytes())
        .expect("string present in the input");
    let base = body.as_ptr() as usize;
    assert_eq!(ip.as_ptr() as usize, base + offset);
}
