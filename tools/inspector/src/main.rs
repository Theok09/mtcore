use mtcore_protocol::summarize_difference;
use mtcore_schema::{Schema, Value};
use std::process::ExitCode;

fn parse_hex(input: &str) -> Result<Vec<u8>, String> {
    let digits: Vec<u8> = input
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    if digits.len() % 2 != 0 {
        return Err("hex input must have an even number of digits".to_string());
    }
    let mut output = Vec::with_capacity(digits.len() / 2);
    for pair in digits.chunks(2) {
        let high = (pair[0] as char).to_digit(16).ok_or("invalid hex digit")?;
        let low = (pair[1] as char).to_digit(16).ok_or("invalid hex digit")?;
        output.push((high << 4 | low) as u8);
    }
    Ok(output)
}

fn render(value: &Value, indent: usize, output: &mut String) {
    let pad = " ".repeat(indent);
    match value {
        Value::Object(object) => {
            output.push_str(&format!(
                "{pad}{} ({} fields)\n",
                object.name,
                object.fields.len()
            ));
            for (name, field) in &object.fields {
                output.push_str(&format!("{pad}  {name} = "));
                render_inline(field, indent + 2, output);
            }
        }
        other => {
            output.push_str(&pad);
            render_inline(other, indent, output);
        }
    }
}

fn render_inline(value: &Value, indent: usize, output: &mut String) {
    match value {
        Value::Object(_) => {
            output.push('\n');
            render(value, indent, output);
        }
        Value::Vector(items) => {
            output.push_str(&format!("vector of {}\n", items.len()));
            for (index, item) in items.iter().enumerate() {
                output.push_str(&format!("{}  [{index}] ", " ".repeat(indent)));
                render_inline(item, indent + 2, output);
            }
        }
        Value::Int(number) => output.push_str(&format!("{number}\n")),
        Value::Long(number) => output.push_str(&format!("{number}\n")),
        Value::Double(number) => output.push_str(&format!("{number}\n")),
        Value::Bool(flag) => output.push_str(&format!("{flag}\n")),
        Value::String(text) => output.push_str(&format!("\"{text}\"\n")),
        Value::Bytes(bytes) => {
            output.push_str(&format!("{} bytes: {}\n", bytes.len(), encode_hex(bytes)))
        }
        Value::Int128(bytes) => output.push_str(&format!("int128 {}\n", encode_hex(bytes))),
        Value::Int256(bytes) => output.push_str(&format!("int256 {}\n", encode_hex(bytes))),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push_str(&format!("{byte:02x}"));
    }
    output
}

fn usage() -> String {
    [
        "usage:",
        "  mtcore-inspector decode <hex>      decode TL bytes into a typed tree",
        "  mtcore-inspector difference <hex>  summarize an updates.difference body",
        "  mtcore-inspector schema <name>     print a constructor from the vendored schema",
        "  mtcore-inspector lookup <id>       print the constructor behind a hex or decimal id",
        "  mtcore-inspector stats             report how many constructors and methods exist",
    ]
    .join("\n")
}

fn run(arguments: &[String]) -> Result<String, String> {
    let schema = Schema::embedded().map_err(|error| error.to_string())?;
    match arguments {
        [command] if command == "stats" => Ok(format!(
            "{} constructors and methods, {} bytes of vendored schema",
            schema.len(),
            Schema::vendored_text().len()
        )),
        [command, name] if command == "schema" => {
            let constructor = schema
                .resolve(name)
                .ok_or_else(|| format!("no constructor named {name}"))?;
            let mut output = format!(
                "{} {:#010x} -> {}\n",
                constructor.name, constructor.id, constructor.kind
            );
            for param in &constructor.params {
                let condition = param
                    .condition
                    .as_ref()
                    .map(|condition| format!(" if {}.{}", condition.field, condition.bit))
                    .unwrap_or_default();
                output.push_str(&format!(
                    "  {}: {:?}{}\n",
                    param.name, param.field_type, condition
                ));
            }
            Ok(output)
        }
        [command, id] if command == "lookup" => {
            let value = if let Some(hex) = id.strip_prefix("0x") {
                u32::from_str_radix(hex, 16).map_err(|_| "invalid id".to_string())?
            } else {
                id.parse::<u32>().map_err(|_| "invalid id".to_string())?
            };
            let constructor = schema
                .by_id(value)
                .ok_or_else(|| format!("no constructor with id {value:#010x}"))?;
            Ok(format!(
                "{} {} -> {}\n",
                constructor.name, value, constructor.kind
            ))
        }
        [command, payload] if command == "decode" => {
            let bytes = parse_hex(payload)?;
            let value = schema.decode(&bytes).map_err(|error| error.to_string())?;
            let mut output = String::new();
            render(&value, 0, &mut output);
            Ok(output)
        }
        [command, payload] if command == "difference" => {
            let bytes = parse_hex(payload)?;
            let summary =
                summarize_difference(schema, &bytes).map_err(|error| error.to_string())?;
            Ok(format!(
                "state pts={} qts={} date={} seq={} unread={}\nnew messages {} encrypted {} too_long {:?}\nupdates {:?}\n",
                summary.state.pts,
                summary.state.qts,
                summary.state.date,
                summary.state.seq,
                summary.state.unread_count,
                summary.new_message_count,
                summary.encrypted_message_count,
                summary.too_long_pts,
                summary.update_kinds
            ))
        }
        _ => Err(usage()),
    }
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match run(&arguments) {
        Ok(output) => {
            print!("{output}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
