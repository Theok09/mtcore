mod support;

use mtcore_crypto::{sha1, sha256};
use mtcore_protocol::{
    AuthKey, Handshake, HandshakeError, HandshakeState, Outcome, UnencryptedMessage,
};
use support::{ScriptedRandom, fixture_decrypt, fixture_key, hex, test_key};

const NONCE: &str = "51A1143FC7A3666BE4BE54D6890A02DC";
const SERVER_NONCE: &str = "63248F6748214EAB8A2F4CC876E11974";
const NEW_NONCE: &str = "BF8CB5BD9C5B4FE7CF24D64D281F89311576D53C0DA65A83267E57315414C9A6";
const SAMPLE_REQUEST_PQ: &str = "F18E7EBE51A1143FC7A3666BE4BE54D6890A02DC";
const SAMPLE_RES_PQ: &str = "6324160551A1143FC7A3666BE4BE54D6890A02DC63248F6748214EAB8A2F4CC876E11974082E9CDB98C80CDA4B00000015C4B51C0300000085FD64DE851D9DD0A5B7F709355FC30B216BE86C022BB4C3";
const SAMPLE_SERVER_DH_PARAMS_OK: &str = "5C07E8D051A1143FC7A3666BE4BE54D6890A02DC63248F6748214EAB8A2F4CC876E11974FE500200C334D313064174F443CE90E13C835FAEA6AE9677089A0781CC8C17ADC8FF5B5072934C1DFB1F2B9222197DE806186E6612E0CFA2593809B4B91B49F006FFBBD9EAAADE1EEDCA046F500A77BB538E3C2F02A4A6814DF0BC77993E493B7F2C98344F674455A90A541070740F4B811FFF4B80B161737E0E867FF20D03BE6B52BA66F7319D03B621732E1C880202EAF61DF31DE831E7AC97B0FFDBFFFFA7019D399553F37B645913238443F4C560A59A5BA6AA6BFAEB159FD2291FCDA49A23E8009196B8062DD424F45D3B43538C68B2C070A845C260052DD3C266659FA6C0C6A8FF36FBFF8DAB36E06BEB5E18AFE38027FDA45E65884A503402840E21C1869101F4C613E9EDA61C2EB0AA987046F8069C2C002EE48A95844DD62E0E4B612257391B014D3B043D7C193F936352F9D799CC4017CA544896BB09B3B5B8B70C2C5E48295A82CF13BCF5FB0BA52991EC5C25188AB783CBCED3573BABB255E82741EAF4941609AEFF960A4F2B41F92E78595141EBC73677E09104B8690D3E3C30FCA78BB0F97B4336E925BCB0C85A805458EE7B8DAD7599388C338394FB317C0C6BD5EC2CD564177EC059E9705EFAF2048ED0B014EA89C60EE48CC547FE51CE4D0F13DEA2ABEA9F2425B3FA2987D960EDEF619B67921B2E92219C81F709C2924414932257D5F3EEB12D0AAF2B29511988DACC966792D7E26F04EF5F78CC18F8A9C620668FD76A668AC6E6D43474BFB5CFC927C15B5D1FD531F50B7EDFFCD50F6F04A0884566CC858D05A2B846D69A8799D36022112ACCCA567D6B5EFE799AC93DE439A7D16CE61C16B02F89AD9ACBD045111BC5F1";
const SAMPLE_SET_CLIENT_DH_PARAMS: &str = "1F5F04F551A1143FC7A3666BE4BE54D6890A02DC63248F6748214EAB8A2F4CC876E11974FE500100136CA7E1F58C243372404792D3519F815AA6EC5E0324B2B11D89197CE5FFCDC2E53C5444A399E9C2111C143D1DFDA34932FC5F290EF51E28BE6AD31F68FB6CE9A8273EAD64262D78A5E132E5789E2620CD9C6E4C0A259E8B154FB07BA4725E9F883D2FA8EC59CAA7F683586CC35C3231B2023675C2759CB4194F6BBBC46EA47827CF2B07242357B6FC300EF086AF41D98E06C4DE2FCC41CD9216AF01D30A0DBA421D928D1D7386ECA1D18CA6772466169173425C272A22D78D9E55BEA4DB25EB9BD32D31115563AE2BFCD0374CEAEF3E42661F9059228BFCA3DF79F2E77C4AA5CBCF03963783CE0D6257399F7A4DD644BF1E57F19A9DF46172ECED9610C4F6A5A57FA4D08173732B1BA95B992B8B633A474A9D8FD18BDC673077178C5C20506FD226399C1F87D022C5C395428D92B8E4E39218EA68D3D6E010BBFFE839F8D124C5C458BCDF8FE5F25190F97C0C46C206";
const SAMPLE_DH_GEN_OK: &str = "34F7CB3B51A1143FC7A3666BE4BE54D6890A02DC63248F6748214EAB8A2F4CC876E11974AA404B58DF404D8F363772B14CE5A56F";
const SAMPLE_RSA_PADDING: &str = "CAA2EE40A79783204C32BE8CB0EB37F550E2B037C8D587641F0AA0CC5A00ED9A482D035C8535ECC4E1D7FD961765525AD4E09497F9152C013CC14E9D50357A280F33E60E86AEF0B92775947BDF76D95966CCD0FF47E06FA6F2C8ACDF";
const SAMPLE_EXPONENT: &str = "96E8D3D298D05AA574B92495F566D0C71C2CA5E1A1FCB18CEFF2408CC57F9E5D5EBD18F3DAFB5FA3DA41F6A73ADB14CF36642882D403A39FD640B9A3B4DEAD433DB0FFA55262EBC89A44324E6F3BEDEA1EB9CA19E465E1135B73497B8567ED842DFCC8F02EB2A8E4C8F923826CDF98D717FBF6F6D55313779163D40E3B18289A7BBCD9CC2B2280B888DCC36117E342D352BE67944CC9C723D928339877E7CB47917A582AB8DAB59A9BFFBEC88A21ECCAF93BAEF9AFB4EE3FB69FFF55A1D7EFAE03328C585E39750506D7C795E5737AFC3FF6CA79C7C205269A8BCB3F03D74DF36CE727E8E3D52663F208AE31B786EC852F1BA4C36EFEE2F8528AD1945E2C7ECF";
const SAMPLE_CLIENT_PADDING: &str = "A813B31F76CD0D537283454A";
const SAMPLE_AUTH_KEY: &str = "8E1081A1B5CA1B399A9A9D7E08BB9A9182AB634F8C03F2A49F944E2F944A9C71EDBA61A32A70D3DADEB33752AE515B16B2D8E75039C40EBE18136775C3727372A8DF486606D671FD63842DF0A44ACC31E68B7B1EC6A731A1DC5C748F0CB46AC00FDE363F0520B51D9B59EAE519EA511A8E8591FC7010DF0B07CDBAB04013DD85172CB54555DC5C982EA0A5DCF4411E798D338B823161FD8C93100B7A426186B4C16F9113521081C8D2075872F4A0CF238034843DC01F2C26828721A2E2FFD93A9B0142B8DF6355C43D9AEF5B448F1CC0D84E0E72A7FF494D4CC3B1650050DDEC5DC321ADA68E420F45098280CEAB58A1CBFAA60FFF3218E56B4741143AC5A6F0";

const SAMPLE_INNER_DATA: &str = "955FF5A9082E9CDB98C80CDA4B000000046A794259000000047012C54300000051A1143FC7A3666BE4BE54D6890A02DC63248F6748214EAB8A2F4CC876E11974BF8CB5BD9C5B4FE7CF24D64D281F89311576D53C0DA65A83267E57315414C9A602000000";

fn sample_temporary_key() -> String {
    let key = test_key();
    for counter in 0..=255u8 {
        let mut candidate = [0x5au8; 32];
        candidate[0] = counter;
        candidate[31] = 0x3c;
        let target = support::rsa_target(
            key.modulus(),
            &hex(SAMPLE_INNER_DATA),
            &hex(SAMPLE_RSA_PADDING),
            &candidate,
        );
        if target.len() < 256 || target.as_slice() < key.modulus().as_slice() {
            return candidate.iter().map(|byte| format!("{byte:02X}")).collect();
        }
    }
    panic!("no usable temporary key");
}

fn sample_handshake() -> (Handshake, ScriptedRandom) {
    let temporary_key = sample_temporary_key();
    let mut random = ScriptedRandom::new(&[
        NONCE,
        NEW_NONCE,
        SAMPLE_RSA_PADDING,
        &temporary_key,
        SAMPLE_EXPONENT,
        SAMPLE_CLIENT_PADDING,
    ]);
    let (handshake, request) =
        Handshake::start(vec![test_key()], 2, true, &mut random).expect("handshake start");
    assert_eq!(request, hex(SAMPLE_REQUEST_PQ));
    (handshake, random)
}

#[test]
fn official_sample_reproduces_the_authorization_key() {
    let (mut handshake, mut random) = sample_handshake();
    let mut res_pq = hex(SAMPLE_RES_PQ);
    res_pq[56..64].copy_from_slice(&test_key().fingerprint().to_le_bytes());
    let outcome = handshake.accept(&res_pq, &mut random).expect("resPQ");
    let Outcome::Reply(request) = outcome else {
        panic!("expected req_DH_params");
    };
    assert_eq!(handshake.state(), HandshakeState::AwaitingServerDhParams);
    assert_eq!(
        u32::from_le_bytes(request[..4].try_into().unwrap()),
        0xd712_e4be
    );
    assert_eq!(&request[4..20], &hex(NONCE)[..]);
    assert_eq!(&request[20..36], &hex(SERVER_NONCE)[..]);
    assert_eq!(&request[52..60], &test_key().fingerprint().to_le_bytes());
    let outcome = handshake
        .accept(&hex(SAMPLE_SERVER_DH_PARAMS_OK), &mut random)
        .expect("server_DH_params_ok");
    let Outcome::Reply(reply) = outcome else {
        panic!("expected set_client_DH_params");
    };
    assert_eq!(reply, hex(SAMPLE_SET_CLIENT_DH_PARAMS));
    assert_eq!(handshake.state(), HandshakeState::AwaitingDhGenOk);
    assert_eq!(handshake.server_time(), Some(1_783_001_185));
    let outcome = handshake
        .accept(&hex(SAMPLE_DH_GEN_OK), &mut random)
        .expect("dh_gen_ok");
    assert_eq!(outcome, Outcome::Complete);
    assert_eq!(handshake.state(), HandshakeState::Complete);
    let auth_key = handshake.auth_key().expect("auth key");
    assert_eq!(auth_key.as_bytes().as_slice(), &hex(SAMPLE_AUTH_KEY)[..]);
    assert_eq!(auth_key.id(), 1_599_023_431_095_748_369);
    let expected_salt = {
        let new_nonce = hex(NEW_NONCE);
        let server_nonce = hex(SERVER_NONCE);
        let mut salt = [0u8; 8];
        for (index, byte) in salt.iter_mut().enumerate() {
            *byte = new_nonce[index] ^ server_nonce[index];
        }
        i64::from_le_bytes(salt)
    };
    assert_eq!(handshake.server_salt(), Some(expected_salt));
    assert_eq!(random.remaining(), 0);
}

#[test]
fn sample_auth_key_identifier_and_nonce_hash() {
    let auth_key = AuthKey::from_slice(&hex(SAMPLE_AUTH_KEY)).expect("auth key");
    assert_eq!(auth_key.id(), 1_599_023_431_095_748_369);
    assert_eq!(
        auth_key.aux_hash(),
        i64::from_le_bytes([0x03, 0x14, 0xf2, 0x9b, 0xc8, 0xb2, 0x46, 0xfc])
    );
    let hash = auth_key.nonce_hash(&hex(NEW_NONCE).try_into().unwrap(), 1);
    assert_eq!(
        hash.as_slice(),
        &hex("AA404B58DF404D8F363772B14CE5A56F")[..]
    );
}

#[test]
fn rejects_unknown_server_key() {
    let (mut handshake, mut random) = sample_handshake();
    let outcome = handshake.accept(&hex(SAMPLE_RES_PQ), &mut random);
    assert!(matches!(outcome, Err(HandshakeError::UnknownServerKey)));
    assert_eq!(handshake.state(), HandshakeState::AwaitingResPq);
}

#[test]
fn rejects_mismatched_nonce() {
    let (mut handshake, mut random) = sample_handshake();
    let mut res_pq = hex(SAMPLE_RES_PQ);
    res_pq[56..64].copy_from_slice(&test_key().fingerprint().to_le_bytes());
    res_pq[4] ^= 0x01;
    assert!(matches!(
        handshake.accept(&res_pq, &mut random),
        Err(HandshakeError::NonceMismatch)
    ));
    assert_eq!(handshake.state(), HandshakeState::AwaitingResPq);
}

#[test]
fn rejects_tampered_encrypted_answer() {
    let (mut handshake, mut random) = sample_handshake();
    let mut res_pq = hex(SAMPLE_RES_PQ);
    res_pq[56..64].copy_from_slice(&test_key().fingerprint().to_le_bytes());
    handshake.accept(&res_pq, &mut random).expect("resPQ");
    let mut answer = hex(SAMPLE_SERVER_DH_PARAMS_OK);
    let position = answer.len() - 8;
    answer[position] ^= 0x40;
    let outcome = handshake.accept(&answer, &mut random);
    assert!(outcome.is_err());
    assert_eq!(handshake.state(), HandshakeState::AwaitingServerDhParams);
}

#[test]
fn rejects_dh_gen_ok_with_wrong_hash() {
    let (mut handshake, mut random) = sample_handshake();
    let mut res_pq = hex(SAMPLE_RES_PQ);
    res_pq[56..64].copy_from_slice(&test_key().fingerprint().to_le_bytes());
    handshake.accept(&res_pq, &mut random).expect("resPQ");
    handshake
        .accept(&hex(SAMPLE_SERVER_DH_PARAMS_OK), &mut random)
        .expect("server_DH_params_ok");
    let mut answer = hex(SAMPLE_DH_GEN_OK);
    let last = answer.len() - 1;
    answer[last] ^= 0x01;
    assert!(matches!(
        handshake.accept(&answer, &mut random),
        Err(HandshakeError::NonceMismatch)
    ));
    assert_eq!(handshake.state(), HandshakeState::AwaitingDhGenOk);
}

#[test]
fn rejects_unsafe_dh_parameters() {
    let (mut handshake, mut random) = sample_handshake();
    let mut res_pq = hex(SAMPLE_RES_PQ);
    res_pq[56..64].copy_from_slice(&test_key().fingerprint().to_le_bytes());
    handshake.accept(&res_pq, &mut random).expect("resPQ");
    let inner = {
        let mut inner = Vec::new();
        inner.extend_from_slice(&0xb589_0dbau32.to_le_bytes());
        inner.extend_from_slice(&hex(NONCE));
        inner.extend_from_slice(&hex(SERVER_NONCE));
        inner.extend_from_slice(&3i32.to_le_bytes());
        inner.extend_from_slice(&[254, 0x00, 0x01, 0x00]);
        inner.extend_from_slice(&[0x01; 256]);
        inner.extend_from_slice(&[254, 0x00, 0x01, 0x00]);
        inner.extend_from_slice(&[0x02; 256]);
        inner.extend_from_slice(&1_783_001_185i32.to_le_bytes());
        inner
    };
    let answer = encrypt_answer(&inner);
    assert!(matches!(
        handshake.accept(&answer, &mut random),
        Err(HandshakeError::UnsafeParameters)
    ));
    assert_eq!(handshake.state(), HandshakeState::AwaitingServerDhParams);
}

#[test]
fn rejects_dh_gen_fail() {
    let (mut handshake, mut random) = sample_handshake();
    let mut res_pq = hex(SAMPLE_RES_PQ);
    res_pq[56..64].copy_from_slice(&test_key().fingerprint().to_le_bytes());
    handshake.accept(&res_pq, &mut random).expect("resPQ");
    handshake
        .accept(&hex(SAMPLE_SERVER_DH_PARAMS_OK), &mut random)
        .expect("server_DH_params_ok");
    let auth_key = handshake.auth_key().expect("auth key").clone();
    let mut body = Vec::new();
    body.extend_from_slice(&0xa69d_ae02u32.to_le_bytes());
    body.extend_from_slice(&hex(NONCE));
    body.extend_from_slice(&hex(SERVER_NONCE));
    body.extend_from_slice(&auth_key.nonce_hash(&hex(NEW_NONCE).try_into().unwrap(), 3));
    assert!(matches!(
        handshake.accept(&body, &mut random),
        Err(HandshakeError::ServerRejected)
    ));
}

fn encrypt_answer(inner: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&sha1(inner));
    payload.extend_from_slice(inner);
    while payload.len() % 16 != 0 {
        payload.push(0x11);
    }
    let (key, iv) = sample_temporary_key_pair();
    support::encrypt_ige(&key, &iv, &mut payload);
    let mut body = Vec::new();
    body.extend_from_slice(&0xd0e8_075cu32.to_le_bytes());
    body.extend_from_slice(&hex(NONCE));
    body.extend_from_slice(&hex(SERVER_NONCE));
    body.push(254);
    body.extend_from_slice(&(payload.len() as u32).to_le_bytes()[..3]);
    body.extend_from_slice(&payload);
    body
}

fn sample_temporary_key_pair() -> ([u8; 32], [u8; 32]) {
    let mut forward = Vec::new();
    forward.extend_from_slice(&hex(NEW_NONCE));
    forward.extend_from_slice(&hex(SERVER_NONCE));
    let mut backward = Vec::new();
    backward.extend_from_slice(&hex(SERVER_NONCE));
    backward.extend_from_slice(&hex(NEW_NONCE));
    let forward_hash = sha1(&forward);
    let backward_hash = sha1(&backward);
    let mut key = [0u8; 32];
    key[..20].copy_from_slice(&forward_hash);
    key[20..].copy_from_slice(&backward_hash[..12]);
    let mut doubled = Vec::new();
    doubled.extend_from_slice(&hex(NEW_NONCE));
    doubled.extend_from_slice(&hex(NEW_NONCE));
    let double_hash = sha1(&doubled);
    let mut iv = [0u8; 32];
    iv[..8].copy_from_slice(&backward_hash[12..20]);
    iv[8..28].copy_from_slice(&double_hash);
    iv[28..].copy_from_slice(&hex(NEW_NONCE)[..4]);
    (key, iv)
}

#[test]
fn unencrypted_envelope_roundtrips_with_handshake_bodies() {
    let (_, random) = sample_handshake();
    let mut handshake = Handshake::start(
        vec![test_key()],
        2,
        true,
        &mut ScriptedRandom::new(&[NONCE]),
    )
    .expect("start")
    .0;
    let message = UnencryptedMessage {
        msg_id: handshake.next_message_id(1_783_001_185),
        body: hex(SAMPLE_REQUEST_PQ),
    };
    let encoded = message.encode();
    assert_eq!(UnencryptedMessage::decode(&encoded).unwrap(), message);
    let _ = random.remaining();
}

#[test]
fn simulated_server_completes_the_handshake() {
    let mut random = support::FallingRandom::new(&[NONCE, NEW_NONCE]);
    let (mut handshake, request) =
        Handshake::start(vec![fixture_key()], 2, false, &mut random).expect("start");
    assert_eq!(request.len(), 20);
    let client_nonce: [u8; 16] = request[4..20].try_into().unwrap();
    let mut server = SimulatedServer::new(client_nonce);
    let res_pq = server.res_pq();
    let Outcome::Reply(request) = handshake.accept(&res_pq, &mut random).expect("resPQ") else {
        panic!("expected req_DH_params");
    };
    server.accept_req_dh_params(&request);
    let answer = server.server_dh_params_ok();
    let Outcome::Reply(reply) = handshake
        .accept(&answer, &mut random)
        .expect("server_DH_params_ok")
    else {
        panic!("expected set_client_DH_params");
    };
    server.accept_set_client_dh_params(&reply);
    let confirmation = server.dh_gen_ok();
    assert_eq!(
        handshake
            .accept(&confirmation, &mut random)
            .expect("dh_gen_ok"),
        Outcome::Complete
    );
    let client_key = handshake.auth_key().expect("client key");
    assert_eq!(client_key.as_bytes(), server.auth_key());
    assert_eq!(client_key.id(), server.auth_key_id());
}

struct SimulatedServer {
    client_nonce: [u8; 16],
    server_nonce: [u8; 16],
    new_nonce: [u8; 32],
    prime: Vec<u8>,
    g_a: Vec<u8>,
    private: Vec<u8>,
    g_b: Vec<u8>,
    auth_key: Vec<u8>,
}

const PQ: u64 = 3_358_800_871_349_344_843;
const GENERATOR: u32 = 3;

impl SimulatedServer {
    fn new(client_nonce: [u8; 16]) -> Self {
        let mut server_nonce = [0u8; 16];
        let mut private = vec![0u8; 32];
        for (index, byte) in server_nonce.iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(11).wrapping_add(1);
        }
        for (index, byte) in private.iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(7).wrapping_add(3);
        }
        Self {
            client_nonce,
            server_nonce,
            new_nonce: [0u8; 32],
            prime: hex(mtcore_protocol_prime()),
            g_a: Vec::new(),
            private,
            g_b: Vec::new(),
            auth_key: Vec::new(),
        }
    }

    fn res_pq(&self) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(&0x0516_2463u32.to_le_bytes());
        output.extend_from_slice(&self.client_nonce);
        output.extend_from_slice(&self.server_nonce);
        output.extend_from_slice(&[8, 0x2e, 0x9c, 0xdb, 0x98, 0xc8, 0x0c, 0xda, 0x4b, 0, 0, 0]);
        output.extend_from_slice(&0x1cb5_c415u32.to_le_bytes());
        output.extend_from_slice(&1u32.to_le_bytes());
        output.extend_from_slice(&fixture_key().fingerprint().to_le_bytes());
        output
    }

    fn accept_req_dh_params(&mut self, request: &[u8]) {
        let mut position = 4 + 16 + 16;
        let p = read_tl_bytes(request, &mut position);
        let q = read_tl_bytes(request, &mut position);
        assert_eq!(
            u64::from_be_bytes(pad_to_eight(&p)) * u64::from_be_bytes(pad_to_eight(&q)),
            PQ
        );
        assert_eq!(
            &request[position..position + 8],
            &fixture_key().fingerprint().to_le_bytes()
        );
        position += 8;
        let encrypted = read_tl_bytes(request, &mut position);
        assert_eq!(encrypted.len(), 256);
        let decrypted = fixture_decrypt(&encrypted);
        let temporary_key_xor = &decrypted[..32];
        let ciphertext = &decrypted[32..];
        let mask = sha256(ciphertext);
        let mut temporary_key = [0u8; 32];
        for index in 0..32 {
            temporary_key[index] = temporary_key_xor[index] ^ mask[index];
        }
        let mut plaintext = ciphertext.to_vec();
        mtcore_crypto::ige_decrypt(&temporary_key, &[0u8; 32], &mut plaintext).expect("padding");
        let mut padded = vec![0u8; 192];
        for index in 0..192 {
            padded[index] = plaintext[191 - index];
        }
        let mut hash_input = Vec::new();
        hash_input.extend_from_slice(&temporary_key);
        hash_input.extend_from_slice(&padded);
        assert_eq!(&sha256(&hash_input)[..], &plaintext[192..224]);
        assert_eq!(
            u32::from_le_bytes(padded[..4].try_into().unwrap()),
            0xa9f5_5f95
        );
        let mut position = 4;
        let pq_bytes = read_tl_bytes(&padded, &mut position);
        assert_eq!(u64::from_be_bytes(pad_to_eight(&pq_bytes)), PQ);
        let _p = read_tl_bytes(&padded, &mut position);
        let _q = read_tl_bytes(&padded, &mut position);
        let inner_nonce: [u8; 16] = padded[position..position + 16].try_into().unwrap();
        let inner_server_nonce: [u8; 16] = padded[position + 16..position + 32].try_into().unwrap();
        self.new_nonce = padded[position + 32..position + 64].try_into().unwrap();
        let dc = i32::from_le_bytes(padded[position + 64..position + 68].try_into().unwrap());
        assert_eq!(inner_nonce, self.client_nonce);
        assert_eq!(inner_server_nonce, self.server_nonce);
        assert_eq!(dc, 2);
    }

    fn server_dh_params_ok(&mut self) -> Vec<u8> {
        let exponent = BigEndian::from_bytes(&self.private);
        let base = BigEndian::from_bytes(&[GENERATOR as u8]);
        let modulus = BigEndian::from_bytes(&self.prime);
        self.g_a = base.pow_mod(&exponent, &modulus).to_fixed(256);
        let mut inner = Vec::new();
        inner.extend_from_slice(&0xb589_0dbau32.to_le_bytes());
        inner.extend_from_slice(&self.client_nonce);
        inner.extend_from_slice(&self.server_nonce);
        inner.extend_from_slice(&GENERATOR.to_le_bytes());
        inner.extend_from_slice(&[254, 0x00, 0x01, 0x00]);
        inner.extend_from_slice(&self.prime);
        inner.extend_from_slice(&[254, 0x00, 0x01, 0x00]);
        inner.extend_from_slice(&self.g_a);
        inner.extend_from_slice(&1_783_001_185i32.to_le_bytes());
        let mut payload = Vec::new();
        payload.extend_from_slice(&sha1(&inner));
        payload.extend_from_slice(&inner);
        while payload.len() % 16 != 0 {
            payload.push(0x5a);
        }
        let (key, iv) = temporary_key(&self.new_nonce, &self.server_nonce);
        mtcore_crypto::ige_encrypt(&key, &iv, &mut payload).expect("answer");
        let mut output = Vec::new();
        output.extend_from_slice(&0xd0e8_075cu32.to_le_bytes());
        output.extend_from_slice(&self.client_nonce);
        output.extend_from_slice(&self.server_nonce);
        output.extend_from_slice(&[254]);
        output.extend_from_slice(&(payload.len() as u32).to_le_bytes()[..3]);
        output.extend_from_slice(&payload);
        output
    }

    fn accept_set_client_dh_params(&mut self, request: &[u8]) {
        assert_eq!(
            u32::from_le_bytes(request[..4].try_into().unwrap()),
            0xf504_5f1f
        );
        let mut position = 4 + 16 + 16;
        let encrypted = read_tl_bytes(request, &mut position);
        let (key, iv) = temporary_key(&self.new_nonce, &self.server_nonce);
        let mut plaintext = encrypted;
        mtcore_crypto::ige_decrypt(&key, &iv, &mut plaintext).expect("client data");
        assert_eq!(
            &sha1(&plaintext[20..plaintext.len() - 12])[..],
            &plaintext[..20]
        );
        let mut reader_position = 20 + 4 + 16 + 16 + 8;
        self.g_b = read_tl_bytes(&plaintext, &mut reader_position);
        let exponent = BigEndian::from_bytes(&self.private);
        let base = BigEndian::from_bytes(&self.g_b);
        let modulus = BigEndian::from_bytes(&self.prime);
        self.auth_key = base.pow_mod(&exponent, &modulus).to_fixed(256);
    }

    fn auth_key(&self) -> &[u8] {
        &self.auth_key
    }

    fn auth_key_id(&self) -> i64 {
        AuthKey::from_slice(&self.auth_key)
            .expect("server key")
            .id()
    }

    fn dh_gen_ok(&self) -> Vec<u8> {
        let auth_key = AuthKey::from_slice(&self.auth_key).expect("server key");
        let mut output = Vec::new();
        output.extend_from_slice(&0x3bcb_f734u32.to_le_bytes());
        output.extend_from_slice(&self.client_nonce);
        output.extend_from_slice(&self.server_nonce);
        output.extend_from_slice(&auth_key.nonce_hash(&self.new_nonce, 1));
        output
    }
}

fn temporary_key(new_nonce: &[u8; 32], server_nonce: &[u8; 16]) -> ([u8; 32], [u8; 32]) {
    let mut forward = Vec::new();
    forward.extend_from_slice(new_nonce);
    forward.extend_from_slice(server_nonce);
    let mut backward = Vec::new();
    backward.extend_from_slice(server_nonce);
    backward.extend_from_slice(new_nonce);
    let forward_hash = sha1(&forward);
    let backward_hash = sha1(&backward);
    let mut key = [0u8; 32];
    key[..20].copy_from_slice(&forward_hash);
    key[20..].copy_from_slice(&backward_hash[..12]);
    let mut doubled = Vec::new();
    doubled.extend_from_slice(new_nonce);
    doubled.extend_from_slice(new_nonce);
    let double_hash = sha1(&doubled);
    let mut iv = [0u8; 32];
    iv[..8].copy_from_slice(&backward_hash[12..20]);
    iv[8..28].copy_from_slice(&double_hash);
    iv[28..].copy_from_slice(&new_nonce[..4]);
    (key, iv)
}

fn read_tl_bytes(input: &[u8], position: &mut usize) -> Vec<u8> {
    let first = input[*position];
    let (header, length) = if first < 254 {
        (1usize, usize::from(first))
    } else {
        (
            4usize,
            usize::from(input[*position + 1])
                | usize::from(input[*position + 2]) << 8
                | usize::from(input[*position + 3]) << 16,
        )
    };
    let start = *position + header;
    let value = input[start..start + length].to_vec();
    *position = start + length + (4 - (header + length) % 4) % 4;
    value
}

fn pad_to_eight(value: &[u8]) -> [u8; 8] {
    let mut output = [0u8; 8];
    output[8 - value.len()..].copy_from_slice(value);
    output
}

fn mtcore_protocol_prime() -> &'static str {
    "C71CAEB9C6B1C9048E6C522F70F13F73980D40238E3E21C14934D037563D930F48198A0AA7C14058229493D22530F4DBFA336F6E0AC925139543AED44CCE7C3720FD51F69458705AC68CD4FE6B6B13ABDC9746512969328454F18FAF8C595F642477FE96BB2A941D5BCD1D4AC8CC49880708FA9B378E3C4F3A9060BEE67CF9A4A4A695811051907E162753B56B0F6B410DBA74D8A84B2A14B3144E0EF1284754FD17ED950D5965B4B9DD46582DB1178D169C6BC465B0D6FF9CA3928FEF5B9AE4E418FC15E83EBEA0F87FA9FF5EED70050DED2849F47BF959D956850CE929851F0D8115F635B105EE2E4E15D04B2454BF6F4FADF034B10403119CD8E3B92FCC5B"
}

struct BigEndian {
    bytes: Vec<u8>,
}

impl BigEndian {
    fn from_bytes(bytes: &[u8]) -> Self {
        let start = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(bytes.len());
        Self {
            bytes: bytes[start..].to_vec(),
        }
    }

    fn pow_mod(&self, exponent: &BigEndian, modulus: &BigEndian) -> BigEndian {
        BigEndian {
            bytes: mtcore_crypto::modpow(&self.bytes, &exponent.bytes, &modulus.bytes)
                .expect("modular exponentiation"),
        }
    }

    fn to_fixed(&self, length: usize) -> Vec<u8> {
        let mut output = vec![0u8; length];
        output[length - self.bytes.len()..].copy_from_slice(&self.bytes);
        output
    }
}
