//! The bodies an actor's UA processes: every media type and content coding
//! but [`UNSUPPORTED_TYPE`] and [`UNSUPPORTED_ENCODING`]. A request whose
//! body is coded so, or whose body or required part is of that type, is
//! refused 415 naming what the UA accepts (RFC 3261 §8.2.3, §20.11; RFC 5621
//! §9). A part or body whose disposition is `handling=optional` is skipped,
//! not refused.

use sip_message::SipRequest;

/// The media type no actor's UA processes.
pub const UNSUPPORTED_TYPE: &str = "application/x-unsupported";

/// The content coding no actor's UA decodes.
pub const UNSUPPORTED_ENCODING: &str = "x-unsupported";

/// The header the 415 refusing a body states, `None` where the UA processes
/// it: `content_type` and `disposition` are the body's own, `encodings` the
/// codings its `Content-Encoding` lines name.
pub fn refusal<'a>(
    content_type: &str,
    disposition: Option<&str>,
    mut encodings: impl Iterator<Item = &'a str>,
    body: &[u8],
) -> Option<(&'static str, &'static str)> {
    if encodings.any(|e| e.trim().eq_ignore_ascii_case(UNSUPPORTED_ENCODING)) {
        return Some(("Accept-Encoding", "identity"));
    }
    let entity = disposition.map(|d| ("Content-Disposition".to_string(), d.to_string()));
    let parts = sip_message::multipart::entity_parts(Some(content_type), entity.as_slice(), body);
    let refused = parts.iter().any(|p| {
        let disposition = p
            .headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("Content-Disposition"))
            .map(|(_, v)| v.as_str());
        required_unsupported(&p.content_type, disposition)
    });
    refused.then_some(("Accept", "application/sdp, text/plain, multipart/mixed"))
}

/// The 415 refusal of `req`'s body ([`refusal`]).
pub(super) fn refusal_of(req: &SipRequest) -> Option<(&'static str, &'static str)> {
    let values = |long: &str, compact: &str| -> Vec<String> {
        let named = |n: &str| n.eq_ignore_ascii_case(long) || n.eq_ignore_ascii_case(compact);
        req.headers().iter().filter(|h| named(&h.name)).map(|h| h.value.to_string()).collect()
    };
    let content_type = values("Content-Type", "c").into_iter().next()?;
    let disposition = values("Content-Disposition", "Content-Disposition").into_iter().next();
    let codings: Vec<String> = values("Content-Encoding", "e")
        .iter()
        .flat_map(|v| v.split(',').map(str::to_owned).collect::<Vec<_>>())
        .collect();
    refusal(&content_type, disposition.as_deref(), codings.iter().map(String::as_str), req.body())
}

/// Whether a body or part of `content_type` under `disposition` is one the UA
/// must process and cannot: [`UNSUPPORTED_TYPE`], its handling not optional
/// (a missing `handling` is `required`, RFC 3261 §20.11).
fn required_unsupported(content_type: &str, disposition: Option<&str>) -> bool {
    let base = content_type.split(';').next().unwrap_or_default().trim();
    let optional = disposition.is_some_and(|d| {
        d.split(';').skip(1).any(|p| {
            let (name, value) = p.split_once('=').unwrap_or((p, ""));
            name.trim().eq_ignore_ascii_case("handling")
                && value.trim().eq_ignore_ascii_case("optional")
        })
    });
    base.eq_ignore_ascii_case(UNSUPPORTED_TYPE) && !optional
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: [&str; 0] = [];

    #[test]
    fn an_unsupported_coding_is_refused_naming_identity() {
        let r = refusal("text/plain", None, [" gzip", "X-Unsupported "].into_iter(), b"x");
        assert_eq!(r, Some(("Accept-Encoding", "identity")));
    }

    #[test]
    fn an_unsupported_type_is_refused_unless_optional() {
        assert!(refusal(UNSUPPORTED_TYPE, None, NONE.into_iter(), b"x").is_some());
        assert!(refusal(UNSUPPORTED_TYPE, Some("render"), NONE.into_iter(), b"x").is_some());
        let optional = Some("render; handling = optional");
        assert_eq!(refusal(UNSUPPORTED_TYPE, optional, NONE.into_iter(), b"x"), None);
        assert_eq!(refusal("application/json", None, NONE.into_iter(), b"{}"), None);
    }

    #[test]
    fn a_required_unsupported_part_is_refused_an_optional_one_skipped() {
        let body = |disposition: &str| {
            format!(
                "--b1\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b1\r\nContent-Type: \
                 {UNSUPPORTED_TYPE}\r\nContent-Disposition: {disposition}\r\n\r\n\x01\x00\r\n--b1--\r\n"
            )
        };
        let ct = "multipart/mixed;boundary=b1";
        let required = body("render;handling=required");
        assert!(refusal(ct, None, NONE.into_iter(), required.as_bytes()).is_some());
        let optional = body("render;handling=optional");
        assert_eq!(refusal(ct, None, NONE.into_iter(), optional.as_bytes()), None);
    }
}
