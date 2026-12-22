use mtcore_tl::{DecodeError, EncodeError, TlReader, TlWriter};

pub const AUTH_SEND_CODE: u32 = 0xa677_244f;
pub const AUTH_SENT_CODE: u32 = 0x5e00_2502;
pub const AUTH_SIGN_IN: u32 = 0x8d52_a951;
pub const AUTH_CHECK_PASSWORD: u32 = 0xd18b_4d16;
pub const AUTH_AUTHORIZATION: u32 = 0x2ea2_c0d4;
pub const INPUT_CHECK_PASSWORD_SRP: u32 = 0xd27f_f082;
pub const CODE_SETTINGS: u32 = 0xad25_3d78;
pub const ACCOUNT_GET_PASSWORD: u32 = 0x548a_30f5;
pub const ACCOUNT_PASSWORD: u32 = 0x957b_50fb;
pub const PASSWORD_KDF_SHA256_SHA256_PBKDF2_SHA512_100000_SHA256_MOD_POW: u32 = 0x3a91_2d4a;
pub const SENT_CODE_TYPE_APP: u32 = 0x3dbb_5986;
pub const SENT_CODE_TYPE_SMS: u32 = 0xc000_bba2;
pub const SENT_CODE_TYPE_CALL: u32 = 0x5353_e5a7;
pub const SENT_CODE_TYPE_FLASH_CALL: u32 = 0xab03_c6d9;
pub const SENT_CODE_TYPE_MISSED_CALL: u32 = 0x8200_6484;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginError {
    InvalidConfiguration,
    UnexpectedConstructor,
    UnsupportedCodeDelivery,
    Truncated,
    Decoding(DecodeError),
    Encoding(EncodeError),
}

impl std::fmt::Display for LoginError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfiguration => formatter.write_str("invalid login configuration"),
            Self::UnexpectedConstructor => formatter.write_str("unexpected login constructor"),
            Self::UnsupportedCodeDelivery => {
                formatter.write_str("unsupported code delivery method")
            }
            Self::Truncated => formatter.write_str("truncated login payload"),
            Self::Decoding(error) => write!(formatter, "TL decoding failure: {error:?}"),
            Self::Encoding(error) => write!(formatter, "TL encoding failure: {error:?}"),
        }
    }
}

impl std::error::Error for LoginError {}

impl From<DecodeError> for LoginError {
    fn from(error: DecodeError) -> Self {
        Self::Decoding(error)
    }
}

impl From<EncodeError> for LoginError {
    fn from(error: EncodeError) -> Self {
        Self::Encoding(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodeDelivery {
    App { length: i32 },
    Sms { length: i32 },
    Call { length: i32 },
    FlashCall { pattern: String },
    MissedCall { prefix: String, length: i32 },
    Unsupported(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentCode {
    pub phone_code_hash: String,
    pub delivery: CodeDelivery,
    pub timeout: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordParameters {
    pub has_password: bool,
    pub srp_id: i64,
    pub generator: u32,
    pub prime: Vec<u8>,
    pub salt1: Vec<u8>,
    pub salt2: Vec<u8>,
    pub server_public: Vec<u8>,
}

pub fn send_code_request(
    phone_number: &str,
    api_id: i32,
    api_hash: &str,
) -> Result<Vec<u8>, LoginError> {
    if phone_number.is_empty() || api_id == 0 || api_hash.is_empty() {
        return Err(LoginError::InvalidConfiguration);
    }
    let mut writer = TlWriter::new(256);
    writer.write_u32(AUTH_SEND_CODE)?;
    writer.write_str(phone_number)?;
    writer.write_i32(api_id)?;
    writer.write_str(api_hash)?;
    writer.write_u32(CODE_SETTINGS)?;
    writer.write_i32(0)?;
    Ok(writer.into_vec())
}

pub fn sign_in_request(
    phone_number: &str,
    phone_code_hash: &str,
    code: Option<&str>,
    email_verification: Option<&str>,
) -> Result<Vec<u8>, LoginError> {
    if phone_number.is_empty() || phone_code_hash.is_empty() {
        return Err(LoginError::InvalidConfiguration);
    }
    if code.is_none() && email_verification.is_none() {
        return Err(LoginError::InvalidConfiguration);
    }
    let mut flags = 0i32;
    if code.is_some() {
        flags |= 1;
    }
    if email_verification.is_some() {
        flags |= 2;
    }
    let mut writer = TlWriter::new(256 + phone_code_hash.len());
    writer.write_u32(AUTH_SIGN_IN)?;
    writer.write_i32(flags)?;
    writer.write_str(phone_number)?;
    writer.write_str(phone_code_hash)?;
    if let Some(code) = code {
        writer.write_str(code)?;
    }
    if let Some(value) = email_verification {
        writer.write_str(value)?;
    }
    Ok(writer.into_vec())
}

pub fn check_password_request(
    srp_id: i64,
    public: &[u8; 256],
    proof: &[u8; 32],
) -> Result<Vec<u8>, LoginError> {
    let mut writer = TlWriter::new(320);
    writer.write_u32(AUTH_CHECK_PASSWORD)?;
    writer.write_u32(INPUT_CHECK_PASSWORD_SRP)?;
    writer.write_i64(srp_id)?;
    writer.write_bytes(public)?;
    writer.write_bytes(proof)?;
    Ok(writer.into_vec())
}

pub fn get_password_request() -> Vec<u8> {
    ACCOUNT_GET_PASSWORD.to_le_bytes().to_vec()
}

pub fn parse_sent_code(body: &[u8]) -> Result<SentCode, LoginError> {
    let mut reader = TlReader::new(body, 4096, 16);
    if reader.read_u32()? != AUTH_SENT_CODE {
        return Err(LoginError::UnexpectedConstructor);
    }
    let flags = reader.read_i32()?;
    let constructor = reader.read_u32()?;
    let delivery = match constructor {
        SENT_CODE_TYPE_APP => CodeDelivery::App {
            length: reader.read_i32()?,
        },
        SENT_CODE_TYPE_SMS => CodeDelivery::Sms {
            length: reader.read_i32()?,
        },
        SENT_CODE_TYPE_CALL => CodeDelivery::Call {
            length: reader.read_i32()?,
        },
        SENT_CODE_TYPE_FLASH_CALL => CodeDelivery::FlashCall {
            pattern: reader.read_str()?.to_string(),
        },
        SENT_CODE_TYPE_MISSED_CALL => CodeDelivery::MissedCall {
            prefix: reader.read_str()?.to_string(),
            length: reader.read_i32()?,
        },
        other => CodeDelivery::Unsupported(other),
    };
    let phone_code_hash = reader.read_str()?.to_string();
    if flags & 1 != 0 {
        let _next_type = reader.read_u32()?;
    }
    let timeout = if flags & 2 != 0 {
        Some(reader.read_i32()?)
    } else {
        None
    };
    Ok(SentCode {
        phone_code_hash,
        delivery,
        timeout,
    })
}

pub fn parse_authorization(body: &[u8]) -> bool {
    body.len() >= 4
        && u32::from_le_bytes(body[..4].try_into().unwrap_or_default()) == AUTH_AUTHORIZATION
}

pub fn parse_password(body: &[u8]) -> Result<PasswordParameters, LoginError> {
    let mut reader = TlReader::new(body, 8192, 16);
    if reader.read_u32()? != ACCOUNT_PASSWORD {
        return Err(LoginError::UnexpectedConstructor);
    }
    let flags = reader.read_i32()?;
    let has_password = flags & 4 != 0;
    if flags & 1 != 0 {
        let _recovery = reader.read_str()?;
    }
    if flags & 8 != 0 {
        let _hint = reader.read_str()?;
    }
    if flags & 16 != 0 {
        let _email_pattern = reader.read_str()?;
    }
    if !has_password {
        return Ok(PasswordParameters {
            has_password: false,
            srp_id: 0,
            generator: 0,
            prime: Vec::new(),
            salt1: Vec::new(),
            salt2: Vec::new(),
            server_public: Vec::new(),
        });
    }
    if reader.read_u32()? != PASSWORD_KDF_SHA256_SHA256_PBKDF2_SHA512_100000_SHA256_MOD_POW {
        return Err(LoginError::UnsupportedCodeDelivery);
    }
    let salt1 = reader.read_bytes()?.to_vec();
    let salt2 = reader.read_bytes()?.to_vec();
    let generator = reader.read_i32()?;
    let prime = reader.read_bytes()?.to_vec();
    let server_public = reader.read_bytes()?.to_vec();
    let srp_id = reader.read_i64()?;
    Ok(PasswordParameters {
        has_password: true,
        srp_id,
        generator: generator as u32,
        prime,
        salt1,
        salt2,
        server_public,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn string(value: &str) -> Vec<u8> {
        let mut writer = TlWriter::new(256);
        writer.write_str(value).unwrap();
        writer.into_vec()
    }

    #[test]
    fn builds_send_code_and_sign_in() {
        let request = send_code_request("+15555555555", 1234, "abcdef").expect("send code");
        assert_eq!(
            u32::from_le_bytes(request[..4].try_into().unwrap()),
            AUTH_SEND_CODE
        );
        assert!(request.len() > 30);
        assert!(send_code_request("", 1, "x").is_err());
        let sign_in =
            sign_in_request("+15555555555", "hash", Some("12345"), None).expect("sign in");
        assert_eq!(
            u32::from_le_bytes(sign_in[..4].try_into().unwrap()),
            AUTH_SIGN_IN
        );
        assert_eq!(i32::from_le_bytes(sign_in[4..8].try_into().unwrap()), 1);
        assert!(sign_in_request("+1", "hash", None, None).is_err());
        let with_email = sign_in_request("+1", "hash", None, Some("mail@example.org")).unwrap();
        assert_eq!(i32::from_le_bytes(with_email[4..8].try_into().unwrap()), 2);
    }

    #[test]
    fn parses_sent_code_variants() {
        let mut body = Vec::new();
        body.extend_from_slice(&AUTH_SENT_CODE.to_le_bytes());
        body.extend_from_slice(&3i32.to_le_bytes());
        body.extend_from_slice(&SENT_CODE_TYPE_SMS.to_le_bytes());
        body.extend_from_slice(&5i32.to_le_bytes());
        body.extend_from_slice(&string("code-hash"));
        body.extend_from_slice(&0x226c_ce80u32.to_le_bytes());
        body.extend_from_slice(&60i32.to_le_bytes());
        let parsed = parse_sent_code(&body).expect("sent code");
        assert_eq!(parsed.phone_code_hash, "code-hash");
        assert_eq!(parsed.delivery, CodeDelivery::Sms { length: 5 });
        assert_eq!(parsed.timeout, Some(60));

        let mut flash = Vec::new();
        flash.extend_from_slice(&AUTH_SENT_CODE.to_le_bytes());
        flash.extend_from_slice(&0i32.to_le_bytes());
        flash.extend_from_slice(&SENT_CODE_TYPE_FLASH_CALL.to_le_bytes());
        flash.extend_from_slice(&string("9*"));
        flash.extend_from_slice(&string("hash"));
        let parsed = parse_sent_code(&flash).expect("flash call");
        assert_eq!(
            parsed.delivery,
            CodeDelivery::FlashCall {
                pattern: "9*".to_string()
            }
        );
        assert_eq!(parsed.timeout, None);
        assert_eq!(
            parse_sent_code(&[1, 2, 3, 4]),
            Err(LoginError::UnexpectedConstructor)
        );
    }

    #[test]
    fn parses_password_parameters() {
        let mut body = Vec::new();
        body.extend_from_slice(&ACCOUNT_PASSWORD.to_le_bytes());
        body.extend_from_slice(&4i32.to_le_bytes());
        body.extend_from_slice(
            &PASSWORD_KDF_SHA256_SHA256_PBKDF2_SHA512_100000_SHA256_MOD_POW.to_le_bytes(),
        );
        body.extend_from_slice(&string("salt-one"));
        body.extend_from_slice(&string("salt-two"));
        body.extend_from_slice(&3i32.to_le_bytes());
        let prime = vec![0xc7u8; 256];
        body.extend_from_slice(&{
            let mut writer = TlWriter::new(300);
            writer.write_bytes(&prime).unwrap();
            writer.into_vec()
        });
        body.extend_from_slice(&string("server-public"));
        body.extend_from_slice(&99i64.to_le_bytes());
        let parsed = parse_password(&body).expect("password");
        assert!(parsed.has_password);
        assert_eq!(parsed.generator, 3);
        assert_eq!(parsed.prime.len(), 256);
        assert_eq!(parsed.salt1, b"salt-one");
        assert_eq!(parsed.server_public, b"server-public");
        assert_eq!(parsed.srp_id, 99);

        let mut unprotected = Vec::new();
        unprotected.extend_from_slice(&ACCOUNT_PASSWORD.to_le_bytes());
        unprotected.extend_from_slice(&0i32.to_le_bytes());
        let parsed = parse_password(&unprotected).expect("no password");
        assert!(!parsed.has_password);
    }

    #[test]
    fn method_ids_match_the_current_schema() {
        assert_eq!(AUTH_SEND_CODE, 0xa677_244f);
        assert_eq!(AUTH_SIGN_IN, 0x8d52_a951);
        assert_eq!(AUTH_CHECK_PASSWORD, 0xd18b_4d16);
        assert_eq!(INPUT_CHECK_PASSWORD_SRP, 0xd27f_f082);
        assert_eq!(CODE_SETTINGS, 0xad25_3d78);
        assert_eq!(ACCOUNT_GET_PASSWORD, 0x548a_30f5);
        assert_eq!(ACCOUNT_PASSWORD, 0x957b_50fb);
        assert_eq!(
            PASSWORD_KDF_SHA256_SHA256_PBKDF2_SHA512_100000_SHA256_MOD_POW,
            0x3a91_2d4a
        );
        let request = sign_in_request("+15551234", "hash", Some("12345"), None).expect("sign in");
        assert_eq!(
            u32::from_le_bytes(request[..4].try_into().unwrap()),
            AUTH_SIGN_IN
        );
        let request = get_password_request();
        assert_eq!(
            u32::from_le_bytes(request[..4].try_into().unwrap()),
            ACCOUNT_GET_PASSWORD
        );
    }

    #[test]
    fn builds_check_password() {
        let request = check_password_request(7, &[1u8; 256], &[2u8; 32]).expect("check password");
        assert_eq!(
            u32::from_le_bytes(request[..4].try_into().unwrap()),
            AUTH_CHECK_PASSWORD
        );
        assert_eq!(
            u32::from_le_bytes(request[4..8].try_into().unwrap()),
            INPUT_CHECK_PASSWORD_SRP
        );
        assert_eq!(i64::from_le_bytes(request[8..16].try_into().unwrap()), 7);
        assert!(parse_authorization(&AUTH_AUTHORIZATION.to_le_bytes()));
        assert!(!parse_authorization(&[0u8; 4]));
    }
}
