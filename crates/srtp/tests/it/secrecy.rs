//! What the `Debug` of each public type that holds a key, or that is made
//! from one, prints: the whole text, so a byte of key in it fails.

use srtp::sdes::{read, write, SdesError};
use srtp::{Lifetime, MasterKey, Mki, RekeyError, Suite};

use crate::common::{ends, key, protected_rtp, rtp, unprotected_rtp};

#[test]
fn no_debug_prints_key_material() {
    let suite = Suite::AeadAes128Gcm;
    let lifetime = Lifetime::new(5).expect("not 0");
    let mki = Mki::new(&[1, 2]).expect("an MKI");
    let master = key(suite, 1).with_lifetime(lifetime).with_mki(mki);
    let printed = "MasterKey { suite: AeadAes128Gcm, lifetime: Some(Lifetime(5)), \
                   mki: Some(Mki([1, 2])), .. }";
    assert_eq!(format!("{master:?}"), printed);
    assert_eq!(format!("{:?}", write(&master)), "KeyParams { .. }");
    let sdes = read(suite, write(&master).as_str()).expect("reads");
    let printed = format!("SdesKey {{ key: {printed}, window_size_hint: None }}");
    assert_eq!(format!("{sdes:?}"), printed);

    let (mut sender, mut receiver) = ends(suite, 1);
    let packet = protected_rtp(&mut sender, &rtp(1, 1)).expect("protected");
    unprotected_rtp(&mut receiver, &packet).expect("taken");
    assert_eq!(format!("{sender:?}"), "Protector { suite: AeadAes128Gcm, sources: 1, .. }");
    assert_eq!(format!("{receiver:?}"), "Unprotector { suite: AeadAes128Gcm, sources: 1, .. }");
    let other = sender.restated(key(suite, 2)).expect_err("a key it does not hold");
    assert_eq!(format!("{other:?}"), "OtherKey");
    let same = sender.rekeyed(key(suite, 1)).expect_err("the key it holds");
    assert_eq!((same, format!("{same:?}")), (RekeyError::SameKey, "SameKey".to_owned()));
}

/// Neither form of an error says a byte of what it refused.
#[test]
fn no_error_prints_key_material() {
    let error = MasterKey::new(Suite::AeadAes256Gcm, &[0xa7; 31], &[0xa7; 12]).expect_err("short");
    let printed = "KeyLengthError { suite: AeadAes256Gcm, key: 31, salt: 12 }";
    assert_eq!(format!("{error:?}"), printed);
    let printed = "a master key of 31 bytes and a salt of 12, not those of AEAD_AES_256_GCM";
    assert_eq!(error.to_string(), printed);

    let misplaced = "inline:AAAA inline:c2VjcmV0";
    let error = read(Suite::AeadAes256Gcm, misplaced).expect_err("a key as a session parameter");
    assert_eq!(error, SdesError::UnknownParameter);
    assert_eq!(
        format!("{error:?} {error}"),
        "UnknownParameter an unknown mandatory session parameter"
    );
}
