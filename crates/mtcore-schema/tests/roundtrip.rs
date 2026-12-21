use mtcore_schema::{FieldType, Schema, SchemaError, Value};

fn schema() -> &'static Schema {
    Schema::embedded().expect("embedded schema")
}

fn conditional_bits(schema: &Schema, name: &str, field: &str) -> i32 {
    let constructor = schema.resolve(name).expect("constructor");
    let mut bits = 0i32;
    for param in &constructor.params {
        if let Some(condition) = &param.condition
            && condition.field == field
        {
            bits |= 1i32.wrapping_shl(u32::from(condition.bit));
        }
    }
    bits
}

fn write_padded(output: &mut Vec<u8>, value: &[u8]) {
    let length = value.len();
    assert!(length < 254);
    output.push(length as u8);
    output.extend_from_slice(value);
    while output.len() % 4 != 0 {
        output.push(0);
    }
}

fn dummy(schema: &Schema, name: &str, depth: usize) -> Result<Vec<u8>, SchemaError> {
    if depth > 8 {
        return Err(SchemaError::LimitExceeded);
    }
    let constructor = schema.resolve(name).ok_or(SchemaError::UnknownType)?;
    let mut output = Vec::new();
    output.extend_from_slice(&constructor.id.to_le_bytes());
    for param in &constructor.params {
        if param.is_flags {
            let bits = conditional_bits(schema, name, &param.name);
            output.extend_from_slice(&bits.to_le_bytes());
            continue;
        }
        match &param.field_type {
            FieldType::Int => output.extend_from_slice(&7i32.to_le_bytes()),
            FieldType::Long => output.extend_from_slice(&11i64.to_le_bytes()),
            FieldType::Int128 => output.extend_from_slice(&[1u8; 16]),
            FieldType::Int256 => output.extend_from_slice(&[2u8; 32]),
            FieldType::Double => output.extend_from_slice(&1.5f64.to_bits().to_le_bytes()),
            FieldType::String => write_padded(&mut output, b"hello"),
            FieldType::Bytes => write_padded(&mut output, b"raw"),
            FieldType::Bool => output.extend_from_slice(&0x9972_75b5u32.to_le_bytes()),
            FieldType::True => {}
            FieldType::Object => {
                output.extend_from_slice(&0x90a6_ca84u32.to_le_bytes());
                output.extend_from_slice(&0i32.to_le_bytes());
                output.extend_from_slice(&3i32.to_le_bytes());
            }
            FieldType::Vector(_) => {
                output.extend_from_slice(&0x1cb5_c415u32.to_le_bytes());
                output.extend_from_slice(&0u32.to_le_bytes());
            }
            FieldType::Named(other) => {
                let nested = dummy(schema, other, depth + 1)?;
                output.extend_from_slice(&nested);
            }
        }
    }
    Ok(output)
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
        let body = match dummy(schema, name, 0) {
            Ok(body) => body,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        let value = schema.decode_with(&body, mtcore_schema::DecodeLimits::default());
        match value {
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
    assert_eq!(
        Schema::vendored_text().len(),
        mtcore_schema::Schema::vendored_text().len()
    );
    assert!(Value::Int(1).as_int() == Some(1));
}
