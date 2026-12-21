use mtcore_network::{ConfigError, DcOption, parse_config, parse_dc_options};
use mtcore_schema::{FieldType, Schema, Value};

fn write_padded(output: &mut Vec<u8>, value: &[u8]) {
    output.push(value.len() as u8);
    output.extend_from_slice(value);
    while output.len() % 4 != 0 {
        output.push(0);
    }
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

fn encode(schema: &Schema, name: &str, depth: usize, overrides: &[(&str, Vec<u8>)]) -> Vec<u8> {
    assert!(depth <= 8);
    let constructor = schema.resolve(name).expect("constructor");
    let mut output = Vec::new();
    output.extend_from_slice(&constructor.id.to_le_bytes());
    for param in &constructor.params {
        if let Some((_, bytes)) = overrides.iter().find(|(field, _)| *field == param.name) {
            output.extend_from_slice(bytes);
            continue;
        }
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
            FieldType::String => write_padded(&mut output, b"fixture"),
            FieldType::Bytes => write_padded(&mut output, b"raw"),
            FieldType::Bool => output.extend_from_slice(&0x9972_75b5u32.to_le_bytes()),
            FieldType::True => {}
            FieldType::Object => {
                output.extend_from_slice(&encode(schema, "messageEmpty", depth + 1, &[]))
            }
            FieldType::Vector(_) => {
                output.extend_from_slice(&0x1cb5_c415u32.to_le_bytes());
                output.extend_from_slice(&0u32.to_le_bytes());
            }
            FieldType::Named(other) => {
                output.extend_from_slice(&encode(schema, other, depth + 1, &[]));
            }
        }
    }
    output
}

fn dc_option(id: i32, ip: &str, port: i32, flags: i32) -> Vec<u8> {
    let mut output = Vec::new();
    output.extend_from_slice(&0x18b7_a10du32.to_le_bytes());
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
fn parses_dc_options_from_a_config_vector() {
    let vector = dc_options(&[
        dc_option(2, "149.154.167.40", 443, 0),
        dc_option(4, "149.154.167.51", 80, 0b10),
    ]);
    let options = parse_dc_options(&vector).expect("dc options");
    assert_eq!(options.len(), 2);
    assert_eq!(options[0].id, 2);
    assert_eq!(options[0].endpoint(), "149.154.167.40:443");
    assert!(!options[0].media_only);
    assert!(options[1].media_only);
    assert_eq!(options[1].port, 80);
}

#[test]
fn parses_a_full_config_body() {
    let schema = Schema::embedded().expect("schema");
    let options = dc_options(&[
        dc_option(2, "149.154.167.40", 443, 0),
        dc_option(2, "149.154.167.41", 443, 0b10),
        dc_option(3, "149.154.175.50", 443, 0b1000),
    ]);
    let body = encode(
        schema,
        "config",
        0,
        &[
            ("date", 1_783_000_000i32.to_le_bytes().to_vec()),
            ("expires", 1_783_003_600i32.to_le_bytes().to_vec()),
            ("this_dc", 2i32.to_le_bytes().to_vec()),
            ("webfile_dc_id", 4i32.to_le_bytes().to_vec()),
            ("dc_options", options),
        ],
    );
    let config = parse_config(&body).expect("config");
    assert_eq!(config.date, 1_783_000_000);
    assert_eq!(config.expires, 1_783_003_600);
    assert_eq!(config.this_dc, 2);
    assert_eq!(config.webfile_dc_id, 4);
    assert!(config.test_mode);
    assert_eq!(config.dc_options.len(), 3);
    let primary = config.dc(2).expect("dc 2");
    assert_eq!(primary.endpoint(), "149.154.167.40:443");
    assert!(config.dc(3).is_none());
    assert!(config.dc(9).is_none());
}

#[test]
fn rejects_payloads_that_are_not_configs() {
    assert_eq!(
        mtcore_network::Config::from_value(&Value::Int(1)),
        Err(ConfigError::NotConfig)
    );
    assert!(matches!(
        parse_config(&[0u8; 4]),
        Err(ConfigError::Schema(_))
    ));
    assert_eq!(parse_dc_options(&[0u8; 4]).expect("empty vector").len(), 0);
    let mut wrong = Vec::new();
    wrong.extend_from_slice(&0x1cb5_c415u32.to_le_bytes());
    wrong.extend_from_slice(&1u32.to_le_bytes());
    wrong.extend_from_slice(&0x90a6_ca84u32.to_le_bytes());
    wrong.extend_from_slice(&0i32.to_le_bytes());
    wrong.extend_from_slice(&1i32.to_le_bytes());
    assert_eq!(
        parse_dc_options(&wrong),
        Err(ConfigError::WrongType("dc_options"))
    );
    let option = DcOption {
        id: 2,
        ip_address: "::1".to_string(),
        port: 443,
        ipv6: true,
        ..DcOption::default()
    };
    assert_eq!(option.endpoint(), "[::1]:443");
}
