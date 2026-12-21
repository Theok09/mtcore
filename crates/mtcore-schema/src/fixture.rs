use crate::{FieldType, Schema, SchemaError};

const MAX_DEPTH: usize = 8;

fn padded(output: &mut Vec<u8>, value: &[u8]) {
    output.push(value.len() as u8);
    output.extend_from_slice(value);
    while output.len() % 4 != 0 {
        output.push(0);
    }
}

fn conditional_bits(constructor: &crate::Constructor, field: &str) -> i32 {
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

pub fn encode_fixture(schema: &Schema, name: &str) -> Result<Vec<u8>, SchemaError> {
    encode_fixture_with(schema, name, &[])
}

pub fn encode_fixture_with(
    schema: &Schema,
    name: &str,
    overrides: &[(&str, &[u8])],
) -> Result<Vec<u8>, SchemaError> {
    build(schema, name, overrides, 0)
}

fn build(
    schema: &Schema,
    name: &str,
    overrides: &[(&str, &[u8])],
    depth: usize,
) -> Result<Vec<u8>, SchemaError> {
    if depth > MAX_DEPTH {
        return Err(SchemaError::LimitExceeded);
    }
    let constructor = schema.resolve(name).ok_or(SchemaError::UnknownType)?;
    let mut output = Vec::new();
    output.extend_from_slice(&constructor.id.to_le_bytes());
    for param in &constructor.params {
        if depth == 0
            && let Some((_, bytes)) = overrides.iter().find(|(field, _)| *field == param.name)
        {
            output.extend_from_slice(bytes);
            continue;
        }
        if param.is_flags {
            let bits = conditional_bits(constructor, &param.name);
            output.extend_from_slice(&bits.to_le_bytes());
            continue;
        }
        match &param.field_type {
            FieldType::Int => output.extend_from_slice(&7i32.to_le_bytes()),
            FieldType::Long => output.extend_from_slice(&11i64.to_le_bytes()),
            FieldType::Int128 => output.extend_from_slice(&[1u8; 16]),
            FieldType::Int256 => output.extend_from_slice(&[2u8; 32]),
            FieldType::Double => output.extend_from_slice(&1.5f64.to_bits().to_le_bytes()),
            FieldType::String => padded(&mut output, b"fixture"),
            FieldType::Bytes => padded(&mut output, b"raw"),
            FieldType::Bool => output.extend_from_slice(&crate::TRUE_CONSTRUCTOR.to_le_bytes()),
            FieldType::True => {}
            FieldType::Object => {
                output.extend_from_slice(&build(schema, "messageEmpty", &[], depth + 1)?);
            }
            FieldType::Vector(_) => {
                output.extend_from_slice(&crate::VECTOR_CONSTRUCTOR.to_le_bytes());
                output.extend_from_slice(&0u32.to_le_bytes());
            }
            FieldType::Named(other) => {
                output.extend_from_slice(&build(schema, other, &[], depth + 1)?);
            }
        }
    }
    Ok(output)
}
