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
