//! The counted length of a call body ([`MsgpackCodec::encoded_len`]): the
//! length of the body `encode` builds, read without building it.

use crate::common::representative_call;
use call::{CallBodyCodec, MsgpackCodec};

#[test]
fn the_counted_length_is_the_encoded_body_s() {
    let codec = MsgpackCodec::new();
    let mut call = representative_call();
    let pad = serde_json::json!({ "pad": "x".repeat(300) });
    call::helpers::set_call_ext(&mut call, "svc", Some(pad));
    let bytes = codec.encode(&call).expect("the call encodes");
    assert_eq!(codec.encoded_len(&call), Some(bytes.len() as u64));
}

#[test]
fn a_body_is_encoded_up_to_its_limit() {
    let codec = MsgpackCodec::new();
    let call = representative_call();
    let bytes = codec.encode(&call).expect("the call encodes");
    let len = bytes.len() as u64;
    let within = |limit| codec.encode_within(&call, limit).expect("the call encodes");
    assert_eq!(within(len), Some(bytes));
    assert_eq!(within(len - 1), None);
    assert_eq!(codec.encoded_len_within(&call, len), Some(len));
    assert!(codec.encoded_len_within(&call, len - 1).is_some_and(|read| read >= len));
}
