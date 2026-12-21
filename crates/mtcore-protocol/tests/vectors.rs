use mtcore_crypto::{ige_decrypt, ige_encrypt, sha256_pair};
use mtcore_protocol::{AuthKey, legacy_message_keys, session_message_keys};
use mtcore_schema::json;

const VECTORS: &str = include_str!("../../../docs/vectors/mtproto-vectors.json");

fn bytes(value: &json::Json) -> Result<Vec<u8>, String> {
    let text = value.as_str().ok_or("expected a hex string")?;
    if text.len() % 2 != 0 {
        return Err("odd hex length".to_string());
    }
    let mut output = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().chunks(2) {
        let high = (pair[0] as char).to_digit(16).ok_or("bad hex")?;
        let low = (pair[1] as char).to_digit(16).ok_or("bad hex")?;
        output.push((high << 4 | low) as u8);
    }
    Ok(output)
}

fn array32(value: &json::Json) -> Result<[u8; 32], String> {
    let data = bytes(value)?;
    data.try_into().map_err(|_| "expected 32 bytes".to_string())
}

fn array16(value: &json::Json) -> Result<[u8; 16], String> {
    let data = bytes(value)?;
    data.try_into().map_err(|_| "expected 16 bytes".to_string())
}

#[test]
fn matches_independently_generated_mtproto_vectors() {
    let root = json::parse(VECTORS).expect("vector file");
    let auth_key_bytes: [u8; 256] = bytes(root.get("auth_key").expect("auth key"))
        .expect("hex")
        .try_into()
        .expect("256 bytes");
    let auth_key = AuthKey::new(auth_key_bytes);
    let plaintext = bytes(root.get("plaintext").expect("plaintext")).expect("hex");
    let msg_key = array16(root.get("msg_key").expect("msg key")).expect("hex");

    let expected = sha256_pair(&auth_key.as_bytes()[88..120], &plaintext);
    assert_eq!(&expected[8..24], &msg_key[..], "msg_key derivation");

    for label in ["client_to_server", "server_to_client"] {
        let section = root.get(label).expect(label);
        let offset = section
            .get("offset")
            .and_then(json::Json::as_i64)
            .unwrap_or(0) as usize;
        let (aes_key, aes_iv) = session_message_keys(&auth_key, &msg_key, offset);
        assert_eq!(
            aes_key,
            array32(section.get("aes_key").expect("aes_key")).expect("hex"),
            "{label} key"
        );
        assert_eq!(
            aes_iv,
            array32(section.get("aes_iv").expect("aes_iv")).expect("hex"),
            "{label} iv"
        );
        let ciphertext = bytes(section.get("ciphertext").expect("ciphertext")).expect("hex");
        let mut data = plaintext.clone();
        ige_encrypt(&aes_key, &aes_iv, &mut data).expect("encrypt");
        assert_eq!(data, ciphertext, "{label} ciphertext");
        ige_decrypt(&aes_key, &aes_iv, &mut data).expect("decrypt");
        assert_eq!(data, plaintext, "{label} round trip");

        let (legacy_key, legacy_iv) = legacy_message_keys(&auth_key, &msg_key, offset);
        assert_eq!(
            legacy_key,
            array32(section.get("legacy_key").expect("legacy key")).expect("hex"),
            "{label} legacy key"
        );
        assert_eq!(
            legacy_iv,
            array32(section.get("legacy_iv").expect("legacy iv")).expect("hex"),
            "{label} legacy iv"
        );
        let legacy_ciphertext =
            bytes(section.get("legacy_ciphertext").expect("legacy ciphertext")).expect("hex");
        let mut data = plaintext.clone();
        ige_encrypt(&legacy_key, &legacy_iv, &mut data).expect("encrypt");
        assert_eq!(data, legacy_ciphertext, "{label} legacy ciphertext");
    }

    let short = bytes(root.get("short_plaintext").expect("short")).expect("hex");
    let expected_short =
        bytes(root.get("short_ciphertext").expect("short ciphertext")).expect("hex");
    let section = root.get("client_to_server").expect("section");
    let (aes_key, aes_iv) = (
        array32(section.get("aes_key").expect("aes_key")).expect("hex"),
        array32(section.get("aes_iv").expect("aes_iv")).expect("hex"),
    );
    let mut data = short.clone();
    ige_encrypt(&aes_key, &aes_iv, &mut data).expect("encrypt");
    assert_eq!(data, expected_short, "short ciphertext");
}
