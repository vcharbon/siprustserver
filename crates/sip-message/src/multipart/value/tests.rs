use super::super::DelimiterFault;
use super::*;

const SDP: &str = "v=0\r\nc=IN IP4 192.0.2.1\r\n";

fn media(raw: &str) -> MediaType {
    MediaType::parse(&SipStr::owned(raw)).unwrap()
}

fn read(content_type: &str, body: &str) -> Result<Multipart, MultipartRefusal> {
    Multipart::read(&media(content_type), &Bytes::copy_from_slice(body.as_bytes()))
}

fn refusal(content_type: &str, body: &str) -> MultipartRefusal {
    read(content_type, body).expect_err("the body does not read")
}

/// A part of type `part_type` stating `lines` in its head and holding `SDP`,
/// alone in a `multipart/mixed` body under `b`.
fn one_part(part_type: &str, lines: &str) -> String {
    format!("--b\r\nContent-Type: {part_type}\r\n{lines}\r\n{SDP}\r\n--b--\r\n")
}

/// Every part's head, type and content, and every range, read off the body
/// itself: the content is the body's own bytes, never a copy.
#[test]
fn a_body_reads_into_its_parts() {
    let body = "pre\r\n--b\r\nContent-Type: application/sdp\r\nContent-ID: <s@x>\r\n\r\n\
                v=0\r\n--b\r\n\r\nplain\r\n--b--\r\nepi";
    let shared = Bytes::copy_from_slice(body.as_bytes());
    let read = Multipart::read(&media("multipart/mixed;boundary=b"), &shared).unwrap();
    assert_eq!(&body[read.preamble()], "pre");
    assert_eq!(&body[read.epilogue()], "\r\nepi");
    let [sdp, plain] = read.parts() else { panic!("two parts: {read:?}") };
    assert!(sdp.media().is_sdp());
    assert_eq!(sdp.head().get(SingleField::ContentId), Some("<s@x>"));
    assert_eq!(&body[sdp.range()], "v=0");
    assert_eq!(sdp.content().as_ref(), b"v=0");
    let within = shared.as_ptr_range();
    assert!(within.contains(&sdp.content().as_ptr()), "the content shares the body's bytes");
    assert_eq!(plain.content_type(), "text/plain", "RFC 2045 §5.2: the default type");
    assert_eq!(&body[plain.range()], "plain");
    assert!(plain.nested().is_none());
}

/// RFC 2046 §5.1.5: a `multipart/digest` part stating no type is a message.
#[test]
fn a_digest_part_stating_no_type_is_a_message() {
    let read = read("multipart/digest;boundary=b", "--b\r\n\r\nFrom: a\r\n--b--").unwrap();
    assert_eq!(read.parts()[0].content_type(), "message/rfc822");
}

/// A multipart part reads by the same rules, its ranges those of the
/// outermost body.
#[test]
fn a_nested_body_reads_by_the_same_rules() {
    let body = format!(
        "--b\r\nContent-Type: multipart/alternative;boundary=c\r\n\r\n\
         --c\r\nContent-Type: text/plain\r\n\r\nhi\r\n--c\r\n\
         Content-Type: application/sdp\r\n\r\n{SDP}\r\n--c--\r\n\r\n--b--\r\n"
    );
    let read = read("multipart/mixed;boundary=b", &body).unwrap();
    let nested = read.parts()[0].nested().expect("the part reads as multipart");
    assert!(nested.media().is("multipart/alternative"));
    assert_eq!(&body[nested.parts()[1].range()], SDP);
    assert_eq!(&body[nested.epilogue()], "\r\n");

    assert_eq!(
        refusal("multipart/mixed;boundary=b", &body.replace(";boundary=c", ";boundary=\"c \"")),
        MultipartRefusal::BoundaryForm { boundary: "c ".into() }
    );
    let at = body.find("--c\r\nContent-Type: application").unwrap();
    let longer =
        body.replacen("--c\r\nContent-Type: application", "--cc\r\nContent-Type: application", 1);
    assert_eq!(
        refusal("multipart/mixed;boundary=b", &longer),
        MultipartRefusal::Delimiter { at, fault: DelimiterFault::NotWhole }
    );
    let past = body.replace("--c--\r\n", "--c--\r\n--c\r\n");
    let at = past.find("--c--\r\n").unwrap() + "--c--\r\n".len();
    assert_eq!(
        refusal("multipart/mixed;boundary=b", &past),
        MultipartRefusal::Delimiter { at, fault: DelimiterFault::PastClose },
        "a nested epilogue, at the offset of the outermost body"
    );
    let rung = body.replace("--c--\r\n", "--c--\r\n\x07");
    let at = rung.find('\x07').unwrap();
    assert_eq!(
        refusal("multipart/mixed;boundary=b", &rung),
        MultipartRefusal::DiscardText { at },
        "a control byte of a nested epilogue, at the offset of the outermost body"
    );
    let unclosed = body.replace("--c--\r\n", "");
    assert_eq!(refusal("multipart/mixed;boundary=b", &unclosed), MultipartRefusal::NoClose);
}

/// `levels` multiparts, each the one part of the one around it, the
/// innermost holding `SDP`.
fn nested(levels: usize) -> (String, String) {
    let mut inner = format!("Content-Type: application/sdp\r\n\r\n{SDP}");
    for level in (0..levels).rev() {
        inner = format!(
            "Content-Type: multipart/mixed;boundary=b{level}\r\n\r\n\
             --b{level}\r\n{inner}\r\n--b{level}--"
        );
    }
    let (head, body) = inner.split_once("\r\n\r\n").unwrap();
    (head.trim_start_matches("Content-Type: ").to_string(), body.to_string())
}

#[test]
fn a_body_nests_down_to_the_depth_cap() {
    let (content_type, body) = nested(MAX_DEPTH);
    assert!(read(&content_type, &body).is_ok());
    let (content_type, body) = nested(MAX_DEPTH + 1);
    assert_eq!(refusal(&content_type, &body), MultipartRefusal::TooDeep { max: MAX_DEPTH });
}

#[test]
fn a_type_with_no_boundary_or_no_multipart_type_does_not_read() {
    let body = one_part("application/sdp", "");
    assert_eq!(refusal("multipart/mixed", &body), MultipartRefusal::NoBoundary);
    assert_eq!(
        refusal("application/sdp", &body),
        MultipartRefusal::NotMultipart { media: "application/sdp".into() }
    );
    let typed = |part_type: &str| refusal("multipart/mixed;boundary=b", &one_part(part_type, ""));
    assert!(matches!(typed("application"), MultipartRefusal::HeadLine { .. }), "no subtype");
}

/// RFC 2045 §6.4: a multipart entity is coded 7bit, 8bit or binary; an SDP
/// part is coded in an identity encoding (RFC 2045 §6.2, RFC 5621 §3.2).
/// Any other part may state any transfer encoding.
#[test]
fn a_part_the_stack_reads_states_an_identity_transfer_encoding() {
    let mixed = "multipart/mixed;boundary=b";
    for identity in ["7bit", "8bit", "binary", "BINARY"] {
        let line = format!("Content-Transfer-Encoding: {identity}\r\n");
        assert!(read(mixed, &one_part("application/sdp", &line)).is_ok(), "{identity}");
    }
    for coded in ["base64", "quoted-printable"] {
        let line = format!("Content-Transfer-Encoding: {coded}\r\n");
        assert_eq!(
            refusal(mixed, &one_part("application/sdp", &line)),
            MultipartRefusal::SdpTransferEncoding { encoding: coded.into() }
        );
        assert!(read(mixed, &one_part("application/octet-stream", &line)).is_ok(), "{coded}");
    }
    let inner = "--c\r\nContent-Type: text/plain\r\n\r\nhi\r\n--c--";
    let body = format!(
        "--b\r\nContent-Type: multipart/mixed;boundary=c\r\nContent-Transfer-Encoding: base64\r\n\
         \r\n{inner}\r\n--b--"
    );
    assert_eq!(
        refusal(mixed, &body),
        MultipartRefusal::MultipartTransferEncoding { encoding: "base64".into() }
    );
}

/// RFC 3261 §8.2.3: the stack decodes no content coding, so a part it reads
/// states none but `identity`; a part it does not read may state one.
#[test]
fn a_part_the_stack_reads_states_no_content_coding() {
    let mixed = "multipart/mixed;boundary=b";
    let gzip = "Content-Encoding: gzip\r\n";
    let refused = refusal(mixed, &one_part("application/sdp", gzip));
    assert_eq!(refused, MultipartRefusal::ContentEncoding { coding: "gzip".into() });
    assert!(refused.is_encoding());
    assert!(read(mixed, &one_part("application/sdp", "Content-Encoding: identity\r\n")).is_ok());
    assert!(read(mixed, &one_part("application/pidf+xml", gzip)).is_ok());
    assert!(!MultipartRefusal::NoClose.is_encoding());
}
