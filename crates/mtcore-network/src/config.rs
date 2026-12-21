use mtcore_schema::{FieldType, Schema, SchemaError, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    Schema(SchemaError),
    NotConfig,
    MissingField(&'static str),
    WrongType(&'static str),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Schema(error) => write!(formatter, "config decoding failure: {error}"),
            Self::NotConfig => formatter.write_str("payload is not a config constructor"),
            Self::MissingField(field) => write!(formatter, "config field {field} is missing"),
            Self::WrongType(field) => write!(formatter, "config field {field} has the wrong type"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl From<SchemaError> for ConfigError {
    fn from(error: SchemaError) -> Self {
        Self::Schema(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DcOption {
    pub id: i32,
    pub ip_address: String,
    pub port: i32,
    pub ipv6: bool,
    pub media_only: bool,
    pub tcpo_only: bool,
    pub cdn: bool,
    pub static_only: bool,
    pub this_port_only: bool,
    pub secret: Option<Vec<u8>>,
}

impl DcOption {
    pub fn endpoint(&self) -> String {
        if self.ipv6 {
            format!("[{}]:{}", self.ip_address, self.port)
        } else {
            format!("{}:{}", self.ip_address, self.port)
        }
    }

    fn from_value(value: &Value) -> Result<Self, ConfigError> {
        if value.object_name() != Some("dcOption") {
            return Err(ConfigError::WrongType("dc_options"));
        }
        let flag = |name: &str| value.field(name).and_then(Value::as_bool).unwrap_or(false);
        Ok(Self {
            id: value
                .field("id")
                .and_then(Value::as_int)
                .ok_or(ConfigError::MissingField("dc_options.id"))?,
            ip_address: value
                .field("ip_address")
                .and_then(Value::as_str)
                .ok_or(ConfigError::MissingField("dc_options.ip_address"))?
                .to_string(),
            port: value
                .field("port")
                .and_then(Value::as_int)
                .ok_or(ConfigError::MissingField("dc_options.port"))?,
            ipv6: flag("ipv6"),
            media_only: flag("media_only"),
            tcpo_only: flag("tcpo_only"),
            cdn: flag("cdn"),
            static_only: flag("static"),
            this_port_only: flag("this_port_only"),
            secret: value
                .field("secret")
                .and_then(Value::as_bytes)
                .map(<[u8]>::to_vec),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Config {
    pub date: i32,
    pub expires: i32,
    pub test_mode: bool,
    pub this_dc: i32,
    pub webfile_dc_id: i32,
    pub dc_options: Vec<DcOption>,
}

impl Config {
    pub fn from_value(value: &Value) -> Result<Self, ConfigError> {
        if value.object_name() != Some("config") {
            return Err(ConfigError::NotConfig);
        }
        let dc_options = value
            .field("dc_options")
            .and_then(Value::as_vector)
            .ok_or(ConfigError::MissingField("dc_options"))?
            .iter()
            .map(DcOption::from_value)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            date: integer(value, "date")?,
            expires: integer(value, "expires")?,
            test_mode: value
                .field("test_mode")
                .and_then(Value::as_bool)
                .ok_or(ConfigError::MissingField("test_mode"))?,
            this_dc: integer(value, "this_dc")?,
            webfile_dc_id: integer(value, "webfile_dc_id")?,
            dc_options,
        })
    }

    pub fn dc(&self, id: i32) -> Option<&DcOption> {
        self.dc_options
            .iter()
            .find(|option| option.id == id && !option.media_only && !option.cdn)
    }
}

fn integer(value: &Value, name: &'static str) -> Result<i32, ConfigError> {
    value
        .field(name)
        .and_then(Value::as_int)
        .ok_or(ConfigError::MissingField(name))
}

fn dc_options_field() -> FieldType {
    FieldType::Vector(Box::new(FieldType::Named("DcOption".to_string())))
}

pub fn parse_dc_options(bytes: &[u8]) -> Result<Vec<DcOption>, ConfigError> {
    parse_dc_options_with(Schema::embedded()?, bytes)
}

pub fn parse_dc_options_with(schema: &Schema, bytes: &[u8]) -> Result<Vec<DcOption>, ConfigError> {
    let value = schema.decode_as(&dc_options_field(), bytes)?;
    let Value::Vector(items) = value else {
        return Err(ConfigError::WrongType("dc_options"));
    };
    items.iter().map(DcOption::from_value).collect()
}

pub fn parse_config(body: &[u8]) -> Result<Config, ConfigError> {
    parse_config_with(Schema::embedded()?, body)
}

pub fn parse_config_with(schema: &Schema, body: &[u8]) -> Result<Config, ConfigError> {
    Config::from_value(&schema.decode(body)?)
}
