use crate::client::ClientError;
use crate::config::ResumeState;
use mtcore_crypto::sha256;
use mtcore_protocol::{AuthKey, SessionState};
use std::io::Write;
use std::path::{Path, PathBuf};

const MAGIC: [u8; 8] = *b"MTCORE\x01\n";
const VERSION: u16 = 1;
const AUTH_KEY_BYTES: usize = 256;
const BODY_BYTES: usize = AUTH_KEY_BYTES + 8 + 8 + 4 + 8 + 4 + 4;
const CHECKSUM_BYTES: usize = 32;

#[derive(Debug)]
pub enum PersistError {
    Io(std::io::Error),
    Corrupt,
    UnsupportedVersion(u16),
    BadChecksum,
    ShortWrite,
}

impl std::fmt::Display for PersistError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "persistence I/O failure: {error}"),
            Self::Corrupt => formatter.write_str("the stored session is not a known session file"),
            Self::UnsupportedVersion(version) => {
                write!(
                    formatter,
                    "the stored session uses unsupported version {version}"
                )
            }
            Self::BadChecksum => formatter.write_str("the stored session fails its checksum"),
            Self::ShortWrite => {
                formatter.write_str("the stored session could not be written whole")
            }
        }
    }
}

impl From<std::io::Error> for PersistError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

pub fn encode(state: &ResumeState) -> Vec<u8> {
    let mut body = Vec::with_capacity(BODY_BYTES + CHECKSUM_BYTES + 12);
    body.extend_from_slice(&MAGIC);
    body.extend_from_slice(&VERSION.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&(BODY_BYTES as u32).to_le_bytes());
    body.extend_from_slice(state.auth_key.as_bytes());
    body.extend_from_slice(&state.session.session_id.to_le_bytes());
    body.extend_from_slice(&state.session.salt.to_le_bytes());
    body.extend_from_slice(&state.session.seq_no.to_le_bytes());
    body.extend_from_slice(&state.session.last_msg_id.to_le_bytes());
    body.extend_from_slice(&state.dc.to_le_bytes());
    body.extend_from_slice(&state.server_time.to_le_bytes());
    let digest = sha256(&body);
    body.extend_from_slice(&digest);
    body
}

pub fn decode(bytes: &[u8]) -> Result<ResumeState, PersistError> {
    if bytes.len() < MAGIC.len() + 8 + CHECKSUM_BYTES {
        return Err(PersistError::Corrupt);
    }
    if bytes[..MAGIC.len()] != MAGIC {
        return Err(PersistError::Corrupt);
    }
    let version = u16::from_le_bytes([bytes[8], bytes[9]]);
    if version != VERSION {
        return Err(PersistError::UnsupportedVersion(version));
    }
    let declared = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
    if declared != BODY_BYTES {
        return Err(PersistError::Corrupt);
    }
    let body_end = 16 + declared;
    if bytes.len() != body_end + CHECKSUM_BYTES {
        return Err(PersistError::Corrupt);
    }
    let expected = sha256(&bytes[..body_end]);
    if expected[..] != bytes[body_end..] {
        return Err(PersistError::BadChecksum);
    }
    let body = &bytes[16..body_end];
    let mut key = [0u8; AUTH_KEY_BYTES];
    key.copy_from_slice(&body[..AUTH_KEY_BYTES]);
    let auth_key = AuthKey::new(key);
    let mut position = AUTH_KEY_BYTES;
    let mut take_i64 = |offset: &mut usize| -> i64 {
        let value = i64::from_le_bytes(body[*offset..*offset + 8].try_into().unwrap_or_default());
        *offset += 8;
        value
    };
    let session_id = take_i64(&mut position);
    let salt = take_i64(&mut position);
    let seq_no = u32::from_le_bytes(body[position..position + 4].try_into().unwrap_or_default());
    position += 4;
    let last_msg_id = take_i64(&mut position);
    let dc = i32::from_le_bytes(body[position..position + 4].try_into().unwrap_or_default());
    position += 4;
    let server_time =
        i32::from_le_bytes(body[position..position + 4].try_into().unwrap_or_default());
    Ok(ResumeState {
        auth_key,
        session: SessionState {
            session_id,
            salt,
            seq_no,
            last_msg_id,
        },
        dc,
        server_time,
    })
}

pub fn stub_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".new");
    path.with_file_name(name)
}

pub fn save(path: &Path, state: &ResumeState) -> Result<(), PersistError> {
    let bytes = encode(state);
    let temporary = stub_path(path);
    {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    std::fs::rename(&temporary, path)?;
    if let Ok(directory) = std::fs::File::open(path.parent().unwrap_or(Path::new("."))) {
        let _ = directory.sync_all();
    }
    Ok(())
}

pub fn load(path: &Path) -> Result<ResumeState, PersistError> {
    let bytes = std::fs::read(path)?;
    decode(&bytes)
}

pub fn load_or_none(path: &Path) -> Result<Option<ResumeState>, PersistError> {
    match load(path) {
        Ok(state) => Ok(Some(state)),
        Err(PersistError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub fn client_error(error: PersistError) -> ClientError {
    ClientError::Aborted {
        reason: error.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> ResumeState {
        ResumeState {
            auth_key: AuthKey::new([0x5a; AUTH_KEY_BYTES]),
            session: SessionState {
                session_id: 42,
                salt: 7,
                seq_no: 9,
                last_msg_id: 1_783_000_000_000_000_001,
            },
            dc: 2,
            server_time: 1_783_001_185,
        }
    }

    fn temporary_path(name: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!("mtcore-{name}-{}.bin", std::process::id()));
        path
    }

    #[test]
    fn a_saved_session_loads_back_unchanged() {
        let path = temporary_path("roundtrip");
        save(&path, &state()).expect("save");
        let loaded = load(&path).expect("load");
        assert_eq!(loaded.session.session_id, 42);
        assert_eq!(loaded.session.salt, 7);
        assert_eq!(loaded.session.seq_no, 9);
        assert_eq!(loaded.session.last_msg_id, 1_783_000_000_000_000_001);
        assert_eq!(loaded.dc, 2);
        assert_eq!(loaded.server_time, 1_783_001_185);
        assert_eq!(loaded.auth_key.id(), state().auth_key.id());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_flipped_byte_is_detected() {
        let mut bytes = encode(&state());
        let index = bytes.len() - 40;
        bytes[index] ^= 0x01;
        assert!(matches!(decode(&bytes), Err(PersistError::BadChecksum)));
    }

    #[test]
    fn a_truncated_file_is_rejected() {
        let bytes = encode(&state());
        assert!(matches!(
            decode(&bytes[..bytes.len() - 1]),
            Err(PersistError::Corrupt)
        ));
        assert!(matches!(decode(&bytes[..4]), Err(PersistError::Corrupt)));
    }

    #[test]
    fn an_unknown_version_is_reported() {
        let mut bytes = encode(&state());
        bytes[8] = 9;
        assert!(matches!(
            decode(&bytes),
            Err(PersistError::UnsupportedVersion(9))
        ));
    }

    #[test]
    fn foreign_bytes_are_rejected() {
        assert!(matches!(
            decode(b"not a session file at all"),
            Err(PersistError::Corrupt)
        ));
    }

    #[test]
    fn a_missing_file_is_not_an_error() {
        let path = temporary_path("missing");
        let _ = std::fs::remove_file(&path);
        assert!(load_or_none(&path).expect("load").is_none());
    }

    #[test]
    fn the_stored_file_is_only_readable_by_its_owner() {
        let path = temporary_path("permissions");
        save(&path, &state()).expect("save");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "mode {mode:o}");
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_second_save_replaces_the_first_without_leaving_a_stub() {
        let path = temporary_path("atomic");
        let mut second = state();
        second.session.seq_no = 11;
        save(&path, &state()).expect("first");
        save(&path, &second).expect("second");
        let loaded = load(&path).expect("load");
        assert_eq!(loaded.session.seq_no, 11);
        assert!(!stub_path(&path).exists());
        let _ = std::fs::remove_file(&path);
    }
}
