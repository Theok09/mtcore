#![forbid(unsafe_code)]

pub mod fixture;
pub mod json;

use json::Json;
use std::collections::HashMap;

pub const VECTOR_CONSTRUCTOR: u32 = 0x1cb5_c415;
pub const TRUE_CONSTRUCTOR: u32 = 0x9972_75b5;
pub const FALSE_CONSTRUCTOR: u32 = 0xbc79_9737;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaError {
    Json(json::JsonError),
    InvalidConstructor,
    UnknownConstructor(u32),
    UnknownType,
    UnsupportedCondition,
    MissingFlags,
    Truncated,
    LimitExceeded,
    InvalidUtf8,
}

impl std::fmt::Display for SchemaError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json(error) => write!(formatter, "invalid schema JSON: {error}"),
            Self::InvalidConstructor => formatter.write_str("invalid constructor identifier"),
            Self::UnknownConstructor(id) => write!(formatter, "unknown TL constructor {id:#010x}"),
            Self::UnknownType => formatter.write_str("unknown TL field type"),
            Self::UnsupportedCondition => formatter.write_str("unsupported TL flag condition"),
            Self::MissingFlags => formatter.write_str("conditional field without a flags field"),
            Self::Truncated => formatter.write_str("truncated TL input"),
            Self::LimitExceeded => formatter.write_str("TL decoding limit exceeded"),
            Self::InvalidUtf8 => formatter.write_str("invalid UTF-8 in TL string"),
        }
    }
}

impl std::error::Error for SchemaError {}

impl From<json::JsonError> for SchemaError {
    fn from(error: json::JsonError) -> Self {
        Self::Json(error)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum FieldType {
    Int,
    Long,
    Int128,
    Int256,
    Double,
    String,
    Bytes,
    Bool,
    True,
    Object,
    Vector(Box<FieldType>),
    Named(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Condition {
    pub field: String,
    pub bit: u8,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Param {
    pub name: String,
    pub field_type: FieldType,
    pub condition: Option<Condition>,
    pub is_flags: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Constructor {
    pub id: u32,
    pub name: String,
    pub kind: String,
    pub params: Vec<Param>,
}

#[derive(Debug, Clone, Default)]
pub struct Schema {
    constructors: Vec<Constructor>,
    by_id: HashMap<u32, usize>,
    by_name: HashMap<String, usize>,
}

fn parse_type(text: &str) -> Result<(FieldType, Option<Condition>), SchemaError> {
    if let Some((condition, inner)) = text.split_once('?') {
        let (field, bit) = condition
            .rsplit_once('.')
            .ok_or(SchemaError::UnsupportedCondition)?;
        if field != "flags" && field != "flags2" {
            return Err(SchemaError::UnsupportedCondition);
        }
        let bit = bit
            .parse::<u8>()
            .map_err(|_| SchemaError::UnsupportedCondition)?;
        let (field_type, nested) = parse_type(inner)?;
        if nested.is_some() {
            return Err(SchemaError::UnsupportedCondition);
        }
        return Ok((
            field_type,
            Some(Condition {
                field: field.to_string(),
                bit,
            }),
        ));
    }
    let field_type = match text {
        "#" => FieldType::Int,
        "int" | "Int" => FieldType::Int,
        "long" | "Long" => FieldType::Long,
        "int128" | "Int128" => FieldType::Int128,
        "int256" | "Int256" => FieldType::Int256,
        "double" | "Double" => FieldType::Double,
        "string" | "String" => FieldType::String,
        "bytes" | "Bytes" => FieldType::Bytes,
        "Bool" => FieldType::Bool,
        "true" | "True" => FieldType::True,
        "Object" => FieldType::Object,
        other if other.starts_with('!') => FieldType::Named(other[1..].to_string()),
        other => {
            let inner = other
                .strip_prefix("Vector<")
                .or_else(|| other.strip_prefix("vector<"))
                .and_then(|value| value.strip_suffix('>'));
            match inner {
                Some(inner) => {
                    let (field_type, _) = parse_type(inner)?;
                    FieldType::Vector(Box::new(field_type))
                }
                None => FieldType::Named(other.to_string()),
            }
        }
    };
    Ok((field_type, None))
}

fn parse_constructor(entry: &Json) -> Result<Constructor, SchemaError> {
    let id_text = entry
        .get("id")
        .and_then(|value| match value {
            Json::Integer(value) => Some(*value),
            Json::String(text) => text.parse::<i64>().ok(),
            Json::Number(value) => Some(*value as i64),
            _ => None,
        })
        .ok_or(SchemaError::InvalidConstructor)?;
    let name = entry
        .get("predicate")
        .and_then(Json::as_str)
        .or_else(|| entry.get("method").and_then(Json::as_str))
        .ok_or(SchemaError::InvalidConstructor)?
        .to_string();
    let kind = entry
        .get("type")
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string();
    let params = entry
        .get("params")
        .and_then(Json::as_array)
        .ok_or(SchemaError::InvalidConstructor)?;
    let mut fields = Vec::with_capacity(params.len());
    for param in params {
        let name = param
            .get("name")
            .and_then(Json::as_str)
            .ok_or(SchemaError::InvalidConstructor)?
            .to_string();
        let type_text = param
            .get("type")
            .and_then(Json::as_str)
            .ok_or(SchemaError::InvalidConstructor)?;
        let is_flags = type_text == "#";
        let (field_type, condition) = parse_type(type_text)?;
        fields.push(Param {
            name,
            field_type,
            condition,
            is_flags,
        });
    }
    Ok(Constructor {
        id: id_text as u32,
        name,
        kind,
        params: fields,
    })
}

const VENDORED_SCHEMA: &str = include_str!("../../../schemas/tl-schema.json");

const LAYER_181_CHAT_SCHEMA: &str = include_str!("../../../schemas/layer-181-chat.json");

impl Schema {
    pub fn embedded() -> Result<&'static Schema, SchemaError> {
        static CACHED: std::sync::OnceLock<Result<Schema, SchemaError>> =
            std::sync::OnceLock::new();
        CACHED
            .get_or_init(|| {
                let mut schema = Schema::parse(VENDORED_SCHEMA)?;
                schema.extend_from_json(LAYER_181_CHAT_SCHEMA)?;
                Ok(schema)
            })
            .as_ref()
            .map_err(|error| *error)
    }

    pub fn vendored_text() -> &'static str {
        VENDORED_SCHEMA
    }

    pub fn parse(json_text: &str) -> Result<Self, SchemaError> {
        let mut schema = Schema::default();
        schema.extend_from_json(json_text)?;
        if schema.constructors.is_empty() {
            return Err(SchemaError::InvalidConstructor);
        }
        Ok(schema)
    }

    fn extend_from_json(&mut self, json_text: &str) -> Result<(), SchemaError> {
        let root = json::parse(json_text)?;
        let mut add = |entry: &Json| -> Result<(), SchemaError> {
            let constructor = parse_constructor(entry)?;
            let index = self.constructors.len();
            self.by_id.entry(constructor.id).or_insert(index);
            self.by_name
                .entry(constructor.name.clone())
                .or_insert(index);
            self.constructors.push(constructor);
            Ok(())
        };
        for key in ["constructors", "methods"] {
            if let Some(entries) = root.get(key).and_then(Json::as_array) {
                for entry in entries {
                    add(entry)?;
                }
            }
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.constructors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.constructors.is_empty()
    }

    pub fn by_id(&self, id: u32) -> Option<&Constructor> {
        self.by_id.get(&id).map(|index| &self.constructors[*index])
    }

    pub fn constructor(&self, index: usize) -> Option<&Constructor> {
        self.constructors.get(index)
    }

    pub fn by_name(&self, name: &str) -> Option<&Constructor> {
        self.by_name
            .get(name)
            .map(|index| &self.constructors[*index])
    }

    pub fn by_kind(&self, kind: &str) -> Option<&Constructor> {
        self.constructors
            .iter()
            .find(|constructor| constructor.kind == kind)
    }

    pub fn resolve(&self, name: &str) -> Option<&Constructor> {
        self.by_name(name).or_else(|| self.by_kind(name))
    }

    pub fn decode(&self, bytes: &[u8]) -> Result<Value, SchemaError> {
        self.decode_with(bytes, DecodeLimits::default())
    }

    pub fn decode_with(&self, bytes: &[u8], limits: DecodeLimits) -> Result<Value, SchemaError> {
        let mut cursor = Cursor {
            input: bytes,
            position: 0,
        };
        let id = cursor.u32()?;
        self.decode_constructor(id, &mut cursor, limits, 0)
    }

    pub fn decode_borrowed<'a>(&'a self, bytes: &'a [u8]) -> Result<ValueRef<'a>, SchemaError> {
        self.decode_borrowed_with(bytes, DecodeLimits::default())
    }

    pub fn decode_borrowed_with<'a>(
        &'a self,
        bytes: &'a [u8],
        limits: DecodeLimits,
    ) -> Result<ValueRef<'a>, SchemaError> {
        let mut cursor = Cursor {
            input: bytes,
            position: 0,
        };
        let id = cursor.u32()?;
        self.decode_constructor_borrowed(id, &mut cursor, limits, 0)
    }

    fn decode_constructor_borrowed<'a>(
        &'a self,
        id: u32,
        cursor: &mut Cursor<'a>,
        limits: DecodeLimits,
        depth: usize,
    ) -> Result<ValueRef<'a>, SchemaError> {
        if depth > limits.max_depth {
            return Err(SchemaError::LimitExceeded);
        }
        let index = self
            .by_id
            .get(&id)
            .copied()
            .ok_or(SchemaError::UnknownConstructor(id))?;
        let constructor = &self.constructors[index];
        let mut fields: Vec<(&'a str, ValueRef<'a>)> = Vec::with_capacity(constructor.params.len());
        let mut flags: HashMap<&str, i32> = HashMap::new();
        for param in &constructor.params {
            if param.is_flags {
                let value = cursor.i32()?;
                flags.insert(param.name.as_str(), value);
                fields.push((param.name.as_str(), ValueRef::Int(value)));
                continue;
            }
            if let Some(condition) = &param.condition {
                let current = *flags
                    .get(condition.field.as_str())
                    .ok_or(SchemaError::MissingFlags)?;
                if current & (1 << condition.bit) == 0 {
                    continue;
                }
            }
            let value = self.decode_field_borrowed(&param.field_type, cursor, limits, depth)?;
            fields.push((param.name.as_str(), value));
        }
        Ok(ValueRef::Object(ObjectRef {
            id: constructor.id,
            name: constructor.name.as_str(),
            fields,
        }))
    }

    fn decode_field_borrowed<'a>(
        &'a self,
        field_type: &FieldType,
        cursor: &mut Cursor<'a>,
        limits: DecodeLimits,
        depth: usize,
    ) -> Result<ValueRef<'a>, SchemaError> {
        match field_type {
            FieldType::Int => Ok(ValueRef::Int(cursor.i32()?)),
            FieldType::Long => Ok(ValueRef::Long(cursor.i64()?)),
            FieldType::Int128 => Ok(ValueRef::Int128(
                cursor.bytes(16)?.try_into().unwrap_or_default(),
            )),
            FieldType::Int256 => Ok(ValueRef::Int256(
                cursor.bytes(32)?.try_into().unwrap_or_default(),
            )),
            FieldType::Double => Ok(ValueRef::Double(f64::from_bits(cursor.u64()?))),
            FieldType::String => {
                let length = cursor.length(limits.max_value_bytes)?;
                let bytes = cursor.bytes(length)?;
                let text = std::str::from_utf8(bytes).map_err(|_| SchemaError::InvalidUtf8)?;
                cursor.skip_padding(length)?;
                Ok(ValueRef::Str(text))
            }
            FieldType::Bytes => {
                let length = cursor.length(limits.max_value_bytes)?;
                let bytes = cursor.bytes(length)?;
                cursor.skip_padding(length)?;
                Ok(ValueRef::Bytes(bytes))
            }
            FieldType::Bool => match cursor.u32()? {
                TRUE_CONSTRUCTOR => Ok(ValueRef::Bool(true)),
                FALSE_CONSTRUCTOR => Ok(ValueRef::Bool(false)),
                other => Err(SchemaError::UnknownConstructor(other)),
            },
            FieldType::True => Ok(ValueRef::Bool(true)),
            FieldType::Object | FieldType::Named(_) => {
                let id = cursor.u32()?;
                self.decode_constructor_borrowed(id, cursor, limits, depth + 1)
            }
            FieldType::Vector(inner) => {
                let mut first = cursor.u32()?;
                if first == VECTOR_CONSTRUCTOR {
                    first = cursor.u32()?;
                }
                if first > i32::MAX as u32 {
                    return Err(SchemaError::LimitExceeded);
                }
                let count = first as usize;
                if count > limits.max_items {
                    return Err(SchemaError::LimitExceeded);
                }
                let mut items = Vec::with_capacity(count.min(64));
                for _ in 0..count {
                    items.push(self.decode_field_borrowed(inner, cursor, limits, depth + 1)?);
                }
                Ok(ValueRef::Vector(items))
            }
        }
    }

    pub fn decode_as(&self, field_type: &FieldType, bytes: &[u8]) -> Result<Value, SchemaError> {
        let mut cursor = Cursor {
            input: bytes,
            position: 0,
        };
        self.decode_field(field_type, &mut cursor, DecodeLimits::default(), 0)
    }

    fn decode_constructor(
        &self,
        id: u32,
        cursor: &mut Cursor<'_>,
        limits: DecodeLimits,
        depth: usize,
    ) -> Result<Value, SchemaError> {
        if depth > limits.max_depth {
            return Err(SchemaError::LimitExceeded);
        }
        let index = self
            .by_id
            .get(&id)
            .copied()
            .ok_or(SchemaError::UnknownConstructor(id))?;
        let constructor = &self.constructors[index];
        let mut fields: Vec<(String, Value)> = Vec::with_capacity(constructor.params.len());
        let mut flags: HashMap<&str, i32> = HashMap::new();
        for param in &constructor.params {
            if param.is_flags {
                let value = cursor.i32()?;
                flags.insert(param.name.as_str(), value);
                fields.push((param.name.clone(), Value::Int(value)));
                continue;
            }
            if let Some(condition) = &param.condition {
                let current = *flags
                    .get(condition.field.as_str())
                    .ok_or(SchemaError::MissingFlags)?;
                if current & (1 << condition.bit) == 0 {
                    continue;
                }
            }
            let value = self.decode_field(&param.field_type, cursor, limits, depth)?;
            fields.push((param.name.clone(), value));
        }
        Ok(Value::Object(Object {
            id: constructor.id,
            name: constructor.name.clone(),
            fields,
        }))
    }

    fn decode_field(
        &self,
        field_type: &FieldType,
        cursor: &mut Cursor<'_>,
        limits: DecodeLimits,
        depth: usize,
    ) -> Result<Value, SchemaError> {
        match field_type {
            FieldType::Int => Ok(Value::Int(cursor.i32()?)),
            FieldType::Long => Ok(Value::Long(cursor.i64()?)),
            FieldType::Int128 => Ok(Value::Int128(
                cursor.bytes(16)?.try_into().unwrap_or_default(),
            )),
            FieldType::Int256 => Ok(Value::Int256(
                cursor.bytes(32)?.try_into().unwrap_or_default(),
            )),
            FieldType::Double => Ok(Value::Double(f64::from_bits(cursor.u64()?))),
            FieldType::String => {
                let length = cursor.length(limits.max_value_bytes)?;
                let bytes = cursor.bytes(length)?;
                let text = std::str::from_utf8(bytes).map_err(|_| SchemaError::InvalidUtf8)?;
                cursor.skip_padding(length)?;
                Ok(Value::String(text.to_string()))
            }
            FieldType::Bytes => {
                let length = cursor.length(limits.max_value_bytes)?;
                let bytes = cursor.bytes(length)?.to_vec();
                cursor.skip_padding(length)?;
                Ok(Value::Bytes(bytes))
            }
            FieldType::Bool => match cursor.u32()? {
                TRUE_CONSTRUCTOR => Ok(Value::Bool(true)),
                FALSE_CONSTRUCTOR => Ok(Value::Bool(false)),
                other => Err(SchemaError::UnknownConstructor(other)),
            },
            FieldType::True => Ok(Value::Bool(true)),
            FieldType::Object | FieldType::Named(_) => {
                let id = cursor.u32()?;
                self.decode_constructor(id, cursor, limits, depth + 1)
            }
            FieldType::Vector(inner) => {
                let mut first = cursor.u32()?;
                if first == VECTOR_CONSTRUCTOR {
                    first = cursor.u32()?;
                }
                if first > i32::MAX as u32 {
                    return Err(SchemaError::LimitExceeded);
                }
                let count = first as usize;
                if count > limits.max_items {
                    return Err(SchemaError::LimitExceeded);
                }
                let mut items = Vec::with_capacity(count.min(64));
                for _ in 0..count {
                    items.push(self.decode_field(inner, cursor, limits, depth + 1)?);
                }
                Ok(Value::Vector(items))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ValueRef<'a> {
    Int(i32),
    Long(i64),
    Int128([u8; 16]),
    Int256([u8; 32]),
    Double(f64),
    Str(&'a str),
    Bytes(&'a [u8]),
    Bool(bool),
    Vector(Vec<ValueRef<'a>>),
    Object(ObjectRef<'a>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct ObjectRef<'a> {
    pub id: u32,
    pub name: &'a str,
    pub fields: Vec<(&'a str, ValueRef<'a>)>,
}

impl<'a> ValueRef<'a> {
    pub fn field(&self, name: &str) -> Option<&ValueRef<'a>> {
        match self {
            Self::Object(object) => object
                .fields
                .iter()
                .find(|(field, _)| *field == name)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    pub fn object_name(&self) -> Option<&'a str> {
        match self {
            Self::Object(object) => Some(object.name),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i32> {
        match self {
            Self::Int(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&'a str> {
        match self {
            Self::Str(value) => Some(value),
            _ => None,
        }
    }

    pub fn to_owned(&self) -> Value {
        match self {
            Self::Int(value) => Value::Int(*value),
            Self::Long(value) => Value::Long(*value),
            Self::Int128(value) => Value::Int128(*value),
            Self::Int256(value) => Value::Int256(*value),
            Self::Double(value) => Value::Double(*value),
            Self::Str(value) => Value::String((*value).to_string()),
            Self::Bytes(value) => Value::Bytes((*value).to_vec()),
            Self::Bool(value) => Value::Bool(*value),
            Self::Vector(items) => Value::Vector(items.iter().map(Self::to_owned).collect()),
            Self::Object(object) => Value::Object(Object {
                id: object.id,
                name: object.name.to_string(),
                fields: object
                    .fields
                    .iter()
                    .map(|(field, value)| ((*field).to_string(), value.to_owned()))
                    .collect(),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct DecodeLimits {
    pub max_depth: usize,
    pub max_items: usize,
    pub max_value_bytes: usize,
}

impl DecodeLimits {
    pub fn from_resource_limits(limits: &mtcore_types::ResourceLimits) -> Self {
        Self {
            max_depth: limits.max_decode_depth,
            max_items: limits.max_vector_items,
            max_value_bytes: limits.max_frame_bytes,
        }
    }
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_depth: 32,
            max_items: 65_536,
            max_value_bytes: 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Object {
    pub id: u32,
    pub name: String,
    pub fields: Vec<(String, Value)>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Int(i32),
    Long(i64),
    Int128([u8; 16]),
    Int256([u8; 32]),
    Double(f64),
    String(String),
    Bytes(Vec<u8>),
    Bool(bool),
    Vector(Vec<Value>),
    Object(Object),
}

impl Value {
    pub fn field(&self, name: &str) -> Option<&Value> {
        match self {
            Self::Object(object) => object
                .fields
                .iter()
                .find(|(field, _)| field == name)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    pub fn object_name(&self) -> Option<&str> {
        match self {
            Self::Object(object) => Some(&object.name),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i32> {
        match self {
            Self::Int(value) => Some(*value),
            Self::Long(value) => Some(*value as i32),
            _ => None,
        }
    }

    pub fn as_long(&self) -> Option<i64> {
        match self {
            Self::Long(value) => Some(*value),
            Self::Int(value) => Some(i64::from(*value)),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_vector(&self) -> Option<&[Value]> {
        match self {
            Self::Vector(items) => Some(items),
            _ => None,
        }
    }
}

struct Cursor<'a> {
    input: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    fn bytes(&mut self, count: usize) -> Result<&'a [u8], SchemaError> {
        let end = self
            .position
            .checked_add(count)
            .ok_or(SchemaError::Truncated)?;
        let slice = self
            .input
            .get(self.position..end)
            .ok_or(SchemaError::Truncated)?;
        self.position = end;
        Ok(slice)
    }

    fn u32(&mut self) -> Result<u32, SchemaError> {
        Ok(u32::from_le_bytes(
            self.bytes(4)?
                .try_into()
                .map_err(|_| SchemaError::Truncated)?,
        ))
    }

    fn i32(&mut self) -> Result<i32, SchemaError> {
        Ok(self.u32()? as i32)
    }

    fn u64(&mut self) -> Result<u64, SchemaError> {
        Ok(u64::from_le_bytes(
            self.bytes(8)?
                .try_into()
                .map_err(|_| SchemaError::Truncated)?,
        ))
    }

    fn i64(&mut self) -> Result<i64, SchemaError> {
        Ok(self.u64()? as i64)
    }

    fn length(&mut self, maximum: usize) -> Result<usize, SchemaError> {
        let first = self.bytes(1)?[0];
        if first < 254 {
            Ok(usize::from(first))
        } else {
            if first != 254 {
                return Err(SchemaError::Truncated);
            }
            let header = self.bytes(3)?;
            let length =
                usize::from(header[0]) | usize::from(header[1]) << 8 | usize::from(header[2]) << 16;
            Ok(length)
        }
        .and_then(|length| {
            if length > maximum {
                Err(SchemaError::LimitExceeded)
            } else {
                Ok(length)
            }
        })
    }

    fn skip_padding(&mut self, length: usize) -> Result<(), SchemaError> {
        let header = if length < 254 { 1 } else { 4 };
        let padding = (4 - (header + length) % 4) % 4;
        let mut skipped = 0;
        while skipped < padding {
            let byte = self.bytes(1)?[0];
            if byte != 0 {
                return Err(SchemaError::Truncated);
            }
            skipped += 1;
        }
        Ok(())
    }
}
