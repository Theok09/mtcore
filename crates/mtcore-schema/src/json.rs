#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(f64),
    Integer(i64),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Self::Object(entries) => entries
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Integer(value) => Some(*value),
            Self::Number(value) => Some(*value as i64),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Json]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonError {
    pub offset: usize,
}

impl std::fmt::Display for JsonError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "invalid JSON at offset {}", self.offset)
    }
}

impl std::error::Error for JsonError {}

struct Parser<'a> {
    input: &'a [u8],
    position: usize,
}

impl<'a> Parser<'a> {
    fn error<T>(&self) -> Result<T, JsonError> {
        Err(JsonError {
            offset: self.position,
        })
    }

    fn skip_whitespace(&mut self) {
        while self
            .input
            .get(self.position)
            .is_some_and(|byte| byte.is_ascii_whitespace())
        {
            self.position += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.position).copied()
    }

    fn expect(&mut self, byte: u8) -> Result<(), JsonError> {
        self.skip_whitespace();
        if self.peek() == Some(byte) {
            self.position += 1;
            Ok(())
        } else {
            self.error()
        }
    }

    fn value(&mut self) -> Result<Json, JsonError> {
        self.skip_whitespace();
        match self.peek().ok_or(JsonError {
            offset: self.position,
        })? {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => Ok(Json::String(self.string()?)),
            b't' => self.literal("true", Json::Bool(true)),
            b'f' => self.literal("false", Json::Bool(false)),
            b'n' => self.literal("null", Json::Null),
            _ => self.number(),
        }
    }

    fn literal(&mut self, text: &str, value: Json) -> Result<Json, JsonError> {
        if self.input[self.position..].starts_with(text.as_bytes()) {
            self.position += text.len();
            Ok(value)
        } else {
            self.error()
        }
    }

    fn object(&mut self) -> Result<Json, JsonError> {
        self.expect(b'{')?;
        let mut entries = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.position += 1;
            return Ok(Json::Object(entries));
        }
        loop {
            self.skip_whitespace();
            let key = self.string()?;
            self.expect(b':')?;
            let value = self.value()?;
            entries.push((key, value));
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.position += 1,
                Some(b'}') => {
                    self.position += 1;
                    return Ok(Json::Object(entries));
                }
                _ => return self.error(),
            }
        }
    }

    fn array(&mut self) -> Result<Json, JsonError> {
        self.expect(b'[')?;
        let mut items = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.position += 1;
            return Ok(Json::Array(items));
        }
        loop {
            items.push(self.value()?);
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.position += 1,
                Some(b']') => {
                    self.position += 1;
                    return Ok(Json::Array(items));
                }
                _ => return self.error(),
            }
        }
    }

    fn string(&mut self) -> Result<String, JsonError> {
        self.expect(b'"')?;
        let mut output = String::new();
        loop {
            let byte = self.peek().ok_or(JsonError {
                offset: self.position,
            })?;
            self.position += 1;
            match byte {
                b'"' => return Ok(output),
                b'\\' => {
                    let escape = self.peek().ok_or(JsonError {
                        offset: self.position,
                    })?;
                    self.position += 1;
                    match escape {
                        b'"' => output.push('"'),
                        b'\\' => output.push('\\'),
                        b'/' => output.push('/'),
                        b'b' => output.push('\u{8}'),
                        b'f' => output.push('\u{c}'),
                        b'n' => output.push('\n'),
                        b'r' => output.push('\r'),
                        b't' => output.push('\t'),
                        b'u' => {
                            let mut value = 0u32;
                            for _ in 0..4 {
                                let digit = self.peek().ok_or(JsonError {
                                    offset: self.position,
                                })?;
                                self.position += 1;
                                let digit = (digit as char).to_digit(16).ok_or(JsonError {
                                    offset: self.position,
                                })?;
                                value = value << 4 | digit;
                            }
                            output.push(char::from_u32(value).unwrap_or('\u{fffd}'));
                        }
                        _ => {
                            return self.error();
                        }
                    }
                }
                _ => {
                    let start = self.position - 1;
                    let mut end = self.position;
                    while let Some(next) = self.input.get(end) {
                        if *next == b'"' || *next == b'\\' || *next < 0x20 {
                            break;
                        }
                        end += 1;
                    }
                    let text = std::str::from_utf8(&self.input[start..end])
                        .map_err(|_| JsonError { offset: start })?;
                    output.push_str(text);
                    self.position = end;
                }
            }
        }
    }

    fn number(&mut self) -> Result<Json, JsonError> {
        let start = self.position;
        if self.peek() == Some(b'-') {
            self.position += 1;
        }
        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            self.position += 1;
        }
        let mut integral = true;
        if self.peek() == Some(b'.') {
            integral = false;
            self.position += 1;
            while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                self.position += 1;
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            integral = false;
            self.position += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.position += 1;
            }
            while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                self.position += 1;
            }
        }
        let text = std::str::from_utf8(&self.input[start..self.position])
            .map_err(|_| JsonError { offset: start })?;
        if integral {
            if let Ok(value) = text.parse::<i64>() {
                return Ok(Json::Integer(value));
            }
        }
        text.parse::<f64>()
            .map(Json::Number)
            .map_err(|_| JsonError { offset: start })
    }
}

pub fn parse(input: &str) -> Result<Json, JsonError> {
    let mut parser = Parser {
        input: input.as_bytes(),
        position: 0,
    };
    let value = parser.value()?;
    parser.skip_whitespace();
    if parser.position != input.len() {
        return Err(JsonError {
            offset: parser.position,
        });
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_structures() {
        let input =
            r#"{"a": [1, -2, 3.5], "b": {"c": "text\twith \"escapes\"", "d": true, "e": null}}"#;
        let value = parse(input).expect("json");
        let a = value.get("a").and_then(Json::as_array).expect("array");
        assert_eq!(a[0].as_i64(), Some(1));
        assert_eq!(a[1].as_i64(), Some(-2));
        assert_eq!(a[2], Json::Number(3.5));
        let b = value.get("b").expect("object");
        assert_eq!(
            b.get("c").and_then(Json::as_str),
            Some("text\twith \"escapes\"")
        );
        assert_eq!(b.get("d"), Some(&Json::Bool(true)));
        assert_eq!(b.get("e"), Some(&Json::Null));
    }

    #[test]
    fn rejects_malformed_input() {
        assert!(parse("{").is_err());
        assert!(parse("{\"a\" 1}").is_err());
        assert!(parse("[1,2").is_err());
        assert!(parse("\"unterminated").is_err());
        assert!(parse("{}{}").is_err());
        assert!(parse("tru").is_err());
    }

    #[test]
    fn parses_unicode_escapes() {
        let value = parse(r#""\u0041\u00e9""#).expect("json");
        assert_eq!(value, Json::String("Aé".to_string()));
        let value = parse(r#"{"id": "-1132882121"}"#).expect("json");
        assert_eq!(value.get("id").and_then(Json::as_str), Some("-1132882121"));
    }
}
