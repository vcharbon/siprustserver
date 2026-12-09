use super::*;
use crate::header::{HeaderValue, MediaType, ParamValue};
use crate::sip_str::SipStr;

fn media(raw: &str) -> MediaType {
    MediaType::parse(&SipStr::owned(raw)).unwrap()
}

fn sdp() -> MultipartPart {
    MultipartPart::new("application/sdp", b"v=0\r\nc=IN IP4 192.0.2.1\r\n".to_vec())
}

fn signal() -> MultipartPart {
    MultipartPart::new("application/vnd.example.signal", vec![0x01, 0x00, 0x0a])
        .with_header("Content-Disposition", "signal;handling=optional")
}

fn location() -> MultipartPart {
    MultipartPart::new("application/pidf+xml", b"<presence/>".to_vec())
        .with_header("Content-ID", "<loc@example.invalid>")
}

fn pair(name: &str, value: &str) -> (String, String) {
    (name.to_string(), value.to_string())
}

/// A body that is a description leaves no body.
#[test]
fn a_bare_description_detaches_to_no_body() {
    let none = detach(Some("application/sdp"), &[], &sdp().payload);
    assert_eq!(
        none,
        Attached { content_type: None, headers: Vec::new(), body: Vec::new(), refused: Vec::new() }
    );
}

/// The one part beside the description is the body, its own `Content-`
/// fields and `MIME-Version` the message's (RFC 2045 §4, §9).
#[test]
fn the_one_part_beside_the_description_is_the_body() {
    let source = compose("multipart/mixed", &[sdp(), signal()]).unwrap();
    let one = detach(Some(&source.content_type), &[], &source.body);
    assert_eq!(one.content_type.as_deref(), Some("application/vnd.example.signal"));
    assert_eq!(
        one.headers,
        [pair("MIME-Version", "1.0"), pair("Content-Disposition", "signal;handling=optional")]
    );
    assert_eq!(one.body, signal().payload);
    assert!(one.refused.is_empty(), "{:?}", one.refused);
}

/// Several parts beside the description frame as `multipart/mixed`, each
/// byte-exact with its own entity headers, the description gone wherever it
/// sat.
#[test]
fn several_parts_beside_the_description_stay_framed() {
    let source = compose("multipart/mixed", &[location(), sdp(), signal()]).unwrap();
    let rest = detach(Some(&source.content_type), &[], &source.body);
    let ct = rest.content_type.as_deref().expect("a body");
    assert!(media(ct).is("multipart/mixed"), "{ct}");
    assert_eq!(rest.headers, [pair("MIME-Version", "1.0")]);
    let boundary = media(ct).param("boundary").and_then(ParamValue::as_str).unwrap().to_string();
    let parts = decompose(&rest.body, &boundary).expect("the body reads");
    let types: Vec<&str> = parts.iter().map(LocatedPart::content_type).collect();
    assert_eq!(types, ["application/pidf+xml", "application/vnd.example.signal"]);
    assert_eq!(&rest.body[parts[0].offset..][..parts[0].len], location().payload.as_slice());
    assert_eq!(&rest.body[parts[1].offset..][..parts[1].len], signal().payload.as_slice());
    assert_eq!(parts[1].headers(), signal().headers);
}
