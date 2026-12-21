use mtcore_protocol::SessionError;
use mtcore_tl::TlWriter;

pub const INVOKE_WITH_LAYER: u32 = 0xda9b_0d0d;
pub const INIT_CONNECTION: u32 = 0xc1cd_5ea9;

#[derive(Debug, Clone, Copy)]
pub struct InitConnection<'a> {
    pub layer: i32,
    pub api_id: i32,
    pub device_model: &'a str,
    pub system_version: &'a str,
    pub app_version: &'a str,
    pub system_lang_code: &'a str,
    pub lang_pack: &'a str,
    pub lang_code: &'a str,
}

pub fn wrap_query(init: &InitConnection<'_>, query: &[u8]) -> Result<Vec<u8>, SessionError> {
    let limit = 512usize.saturating_add(query.len());
    let mut writer = TlWriter::new(limit);
    writer
        .write_u32(INVOKE_WITH_LAYER)
        .and_then(|()| writer.write_i32(init.layer))
        .and_then(|()| writer.write_u32(INIT_CONNECTION))
        .and_then(|()| writer.write_i32(0))
        .and_then(|()| writer.write_i32(init.api_id))
        .and_then(|()| writer.write_str(init.device_model))
        .and_then(|()| writer.write_str(init.system_version))
        .and_then(|()| writer.write_str(init.app_version))
        .and_then(|()| writer.write_str(init.system_lang_code))
        .and_then(|()| writer.write_str(init.lang_pack))
        .and_then(|()| writer.write_str(init.lang_code))
        .and_then(|()| writer.write_raw(query))
        .map_err(SessionError::Encoding)?;
    Ok(writer.into_vec())
}

pub fn migration_target(message: &str) -> Option<i32> {
    for prefix in ["PHONE_MIGRATE_", "NETWORK_MIGRATE_", "FILE_MIGRATE_"] {
        if let Some(value) = message.strip_prefix(prefix) {
            return value.trim().parse::<i32>().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_migration_errors() {
        assert_eq!(migration_target("PHONE_MIGRATE_4"), Some(4));
        assert_eq!(migration_target("NETWORK_MIGRATE_2"), Some(2));
        assert_eq!(migration_target("FILE_MIGRATE_11"), Some(11));
        assert_eq!(migration_target("FLOOD_WAIT_30"), None);
        assert_eq!(migration_target("PHONE_MIGRATE_"), None);
    }

    #[test]
    fn wraps_queries_with_layer_and_init_connection() {
        let init = InitConnection {
            layer: 181,
            api_id: 42,
            device_model: "model",
            system_version: "1.0",
            app_version: "0.1",
            system_lang_code: "en",
            lang_pack: "",
            lang_code: "en",
        };
        let body = wrap_query(&init, &[1, 2, 3, 4]).expect("wrap");
        assert_eq!(
            u32::from_le_bytes(body[..4].try_into().unwrap()),
            INVOKE_WITH_LAYER
        );
        assert_eq!(i32::from_le_bytes(body[4..8].try_into().unwrap()), 181);
        assert_eq!(
            u32::from_le_bytes(body[8..12].try_into().unwrap()),
            INIT_CONNECTION
        );
        assert_eq!(i32::from_le_bytes(body[12..16].try_into().unwrap()), 0);
        assert_eq!(i32::from_le_bytes(body[16..20].try_into().unwrap()), 42);
        assert_eq!(&body[body.len() - 4..], &[1, 2, 3, 4]);
    }
}
