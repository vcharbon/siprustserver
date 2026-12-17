use super::*;
use crate::header::HeaderValue;
use crate::sip_str::SipStr;

const OLD: &str = "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\n";
const NEW: &str = "v=0\r\no=- 1 2 IN IP4 192.0.2.1\r\ns=-\r\n";

fn media(raw: &str) -> MediaType {
    MediaType::parse(&SipStr::owned(raw)).unwrap()
}

/// `body` read under `media` and its description located.
fn described(media_type: &str, body: &str) -> DescriptionAt {
    let media = media(media_type);
    let read = Multipart::read(&media, &Bytes::copy_from_slice(body.as_bytes())).unwrap();
    let (_, part) = read.description().expect("the body holds a description");
    DescriptionAt::framed(part.range(), media)
}

#[test]
fn a_bare_description_is_the_new_one() {
    let restated = DescriptionAt::whole(OLD.len()).restated(OLD.as_bytes(), NEW.as_bytes());
    assert_eq!(restated.unwrap(), NEW.as_bytes());
}

/// A part framed by its `Content-Length` too states the restated content's
/// length, and so does every part enclosing it; every other byte stays.
#[test]
fn every_enclosing_content_length_is_restated() {
    let inner = format!(
        "--c\r\nContent-Length: {}\r\nContent-Type: application/sdp\r\n\r\n{OLD}\r\n--c--",
        OLD.len()
    );
    let body = format!(
        "--b\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nhi\r\n\
         --b\r\nContent-Type: multipart/mixed;boundary=c\r\nContent-Length: {}\r\n\r\n{inner}\r\n\
         --b--\r\n",
        inner.len()
    );
    let at = described("multipart/mixed;boundary=b", &body);
    let restated = at.restated(body.as_bytes(), NEW.as_bytes()).unwrap();
    let grown = NEW.len() - OLD.len();
    let expected = body
        .replace(OLD, NEW)
        .replace(
            &format!("Content-Length: {}\r\nContent-Type: app", OLD.len()),
            &format!("Content-Length: {}\r\nContent-Type: app", NEW.len()),
        )
        .replace(
            &format!("Content-Length: {}", inner.len()),
            &format!("Content-Length: {}", inner.len() + grown),
        );
    assert_eq!(String::from_utf8(restated).unwrap(), expected);
}

/// A restated description that would frame the body otherwise is refused,
/// never returned.
#[test]
fn a_description_that_reframes_the_body_is_refused() {
    let body = format!("--b\r\nContent-Type: application/sdp\r\n\r\n{OLD}\r\n--b--\r\n");
    let at = described("multipart/mixed;boundary=b", &body);
    for breaking in ["v=0\r\n--b\r\n\r\nx", "v=0\r\n--B\r\n", "v=0\nx\n--b--"] {
        let refused = at.restated(body.as_bytes(), breaking.as_bytes());
        assert!(
            matches!(refused, Err(MultipartError::ReadBack(_) | MultipartError::OtherParts)),
            "{breaking:?}: {refused:?}"
        );
    }
}

#[test]
fn a_range_that_is_no_part_is_refused() {
    let body = format!("--b\r\nContent-Type: application/sdp\r\n\r\n{OLD}\r\n--b--\r\n");
    let at = DescriptionAt::framed(0..3, media("multipart/mixed;boundary=b"));
    assert_eq!(at.restated(body.as_bytes(), NEW.as_bytes()), Err(MultipartError::NotAPart));
    let other = described("multipart/mixed;boundary=b", &body);
    assert_eq!(other.restated(b"not the body", NEW.as_bytes()), Err(MultipartError::NotAPart));
}

/// A description nested as deep as a body reads ([`MAX_DEPTH`]) is restated
/// in place, each enclosing level kept.
#[test]
fn a_description_at_the_depth_cap_is_restated() {
    let mut inner = format!("Content-Type: application/sdp\r\n\r\n{OLD}");
    for level in (0..MAX_DEPTH).rev() {
        inner = format!(
            "Content-Type: multipart/mixed;boundary=b{level}\r\n\r\n\
             --b{level}\r\n{inner}\r\n--b{level}--"
        );
    }
    let (head, body) = inner.split_once("\r\n\r\n").unwrap();
    let at = described(head.trim_start_matches("Content-Type: "), body);
    let restated = at.restated(body.as_bytes(), NEW.as_bytes()).unwrap();
    assert_eq!(String::from_utf8(restated).unwrap(), body.replace(OLD, NEW));
}

/// An inner `Content-Length` restated to more digits grows the content of
/// every part enclosing it by those digits too.
#[test]
fn an_inner_length_gaining_a_digit_grows_the_outer_one() {
    let old = format!("v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns={}\r\n", "x".repeat(64));
    let new = format!("v=0\r\no=- 1 2 IN IP4 192.0.2.1\r\ns={}\r\n", "x".repeat(69));
    assert_eq!((old.len(), new.len()), (99, 104));
    let framed_in = |sdp: &str| {
        format!(
            "--c\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}\r\n--c--",
            sdp.len()
        )
    };
    let framed_out = |inner: &str| {
        format!(
            "--b\r\nContent-Type: multipart/mixed;boundary=c\r\nContent-Length: {}\r\n\r\n\
             {inner}\r\n--b--\r\n",
            inner.len()
        )
    };
    let body = framed_out(&framed_in(&old));
    let at = described("multipart/mixed;boundary=b", &body);
    let restated = at.restated(body.as_bytes(), new.as_bytes()).unwrap();
    assert_eq!(String::from_utf8(restated).unwrap(), framed_out(&framed_in(&new)));
}
