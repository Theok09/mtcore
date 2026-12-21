#![no_main]
use libfuzzer_sys::fuzz_target;
use mtcore_protocol::{AuthKey, Session};

fuzz_target!(|data: &[u8]| {
    let auth_key = AuthKey::new([0x5a; 256]);
    let Ok(mut session) = Session::new(auth_key, 0x0bad_c0de_1234_5678, 0x0102_0304_0506_0708) else {
        return;
    };
    let _ = session.decode(data);
});
