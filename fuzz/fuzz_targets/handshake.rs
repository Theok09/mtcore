#![no_main]
use libfuzzer_sys::fuzz_target;
use mtcore_crypto::{CryptoError, RandomSource, RsaPublicKey};
use mtcore_protocol::Handshake;

const TEST_KEY: &str = "-----BEGIN RSA PUBLIC KEY-----\nMIIBCgKCAQEAyMEdY1aR+sCR3ZSJrtztKTKqigvO/vBfqACJLZtS7QMgCGXJ6XIRyy7mx66W0/sOFa7/1mAZtEoIokDP3ShoqF4fVNb6XeqgQfaUHd8wJpDWHcR2OFwvplUUI1PLTktZ9uW2WE23b+ixNwJjJGwBDJPQEQFBE+vfmH0JP503wr5INS1poWg/j25sIWeYPHYeOrFp/eXaqhISP6G+q2IeTaWTXpwZj4LzXq5YOpk4bYEQ6mvRq7D1aHWfYmlEGepfaYR8Q0YqvvhYtMte3ITnuSJs171+GDqpdKcSwHnd6FudwGO4pcCOj4WcDuXc2CTHgH8gFTNhp/Y8/SpDOhvn9QIDAQAB\n-----END RSA PUBLIC KEY-----\n";

struct Cyclic(u8);

impl RandomSource for Cyclic {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), CryptoError> {
        for byte in bytes.iter_mut() {
            *byte = self.0;
            self.0 = self.0.wrapping_add(31);
        }
        Ok(())
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(key) = RsaPublicKey::from_pem(TEST_KEY) else {
        return;
    };
    let mut random = Cyclic(data.first().copied().unwrap_or(1));
    let Ok((mut handshake, _)) = Handshake::start(vec![key], 2, true, &mut random) else {
        return;
    };
    let mut random = Cyclic(7);
    let _ = handshake.accept(data, &mut random);
});
