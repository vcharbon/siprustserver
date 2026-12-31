//! The media type describing a body the B2BUA emits. The B2BUA sends its own
//! bodies, so the header describing one is the stack's to state (§16.6); these
//! are the readers every emission site shares.

use lookup_map::LookupSet;
use sip_message::header::{HeaderKey, HeaderName, HeaderValue, MediaType};
use sip_message::multipart::MultipartError;
use sip_message::{
    generators, DescriptionAt, MultipartPart, SipHeader, SipRequest, SipResponse, SipStr,
};

use b2bua_sdk::model::Body;

/// The media type a policy- or peer-supplied value names. The B2BUA emits its
/// own body, so the header describing it is the stack's to state (§16.6). Text
/// the reader rejects is carried as the peer wrote it rather than replaced by a
/// media type this stack invented — the body is still the peer's.
pub fn media_type(text: &str) -> Option<MediaType> {
    Some(
        MediaType::parse(&SipStr::owned(text))
            .unwrap_or_else(|_| MediaType::new(SipStr::owned(text))),
    )
}

/// `application/sdp` — the media type the B2BUA's own offers and answers carry.
pub fn sdp() -> MediaType {
    MediaType::new(SipStr::from_static("application/sdp"))
}

/// Where `body`, typed `content_type` and leaving beside `lines`, holds its
/// session description: [`sip_message::description_at`] under the
/// `Content-Disposition` among `lines`, the one reading `sdp()` makes of the
/// message the body leaves on.
pub fn description_in(
    body: &[u8],
    content_type: Option<&MediaType>,
    lines: &[SipHeader],
) -> Option<DescriptionAt> {
    let disposition = lines
        .iter()
        .find(|line| HeaderName::ContentDisposition.matches(&line.name))
        .map(|line| line.value.as_str());
    sip_message::description_at(content_type?, disposition, body)
}

/// The session description `body` holds, typed `content_type` and leaving
/// beside `lines` ([`description_in`]).
pub fn description_of<'b>(
    body: &'b [u8],
    content_type: Option<&MediaType>,
    lines: &[SipHeader],
) -> Option<&'b [u8]> {
    body.get(description_in(body, content_type, lines)?.range())
}

/// Where `req` holds its session description, as its `Content-Type` and
/// `Content-Disposition` state ([`description_in`]).
pub(crate) fn request_description(req: &SipRequest) -> Option<DescriptionAt> {
    let content_type = req.raw(HeaderName::ContentType).next().and_then(media_type);
    description_in(req.body(), content_type.as_ref(), req.headers())
}

/// `body` with `rewrite` of the description `at` names in its place
/// ([`DescriptionAt::restated`]); `body` as it is where `rewrite` gives
/// nothing or the restatement is refused.
pub(crate) fn spliced(
    body: Vec<u8>,
    at: &DescriptionAt,
    rewrite: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
) -> Vec<u8> {
    restated(&body, at, rewrite).ok().flatten().unwrap_or(body)
}

/// `body` with `rewrite` of the description `at` names in its place, `None`
/// where `rewrite` gives nothing; the refusal of a restatement that would
/// frame the body otherwise ([`DescriptionAt::restated`]).
pub(crate) fn restated(
    body: &[u8],
    at: &DescriptionAt,
    rewrite: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
) -> Result<Option<Vec<u8>>, MultipartError> {
    body.get(at.range()).and_then(rewrite).map(|sdp| at.restated(body, &sdp)).transpose()
}

/// True iff `req` carries a session description: a body typed
/// `application/sdp`, or a `multipart/…` body framing one (RFC 5621 §3.1).
/// What the offer/answer paths read to tell an offer from a delayed-offer
/// INVITE.
pub fn carries_sdp(req: &SipRequest) -> bool {
    req.sdp().is_some()
}

/// The media type of an override's bytes (RFC 3261 §20.15): the one its
/// author states, else the originator's where the bytes are her own body,
/// else `application/sdp`, the type of a description this stack writes. The
/// framing of the originator's body never types bytes she did not write.
/// `None` for an override with no bytes and no stated type.
pub fn override_content_type(a_invite: &SipRequest, body: &Body) -> Option<String> {
    if let Some(stated) = &body.content_type {
        return Some(stated.clone());
    }
    if body.bytes.is_empty() {
        return None;
    }
    let own = (body.bytes.as_slice() == a_invite.body().as_ref())
        .then(|| a_invite.raw(HeaderName::ContentType).next())
        .flatten();
    Some(own.map_or_else(|| sdp().token().to_string(), str::to_string))
}

/// `headers` with the lines describing a sent body ([`Body::descriptors`])
/// beside them, each whose name `headers` does not state already: a body sent
/// whole reads on the new message as it read on the one it was taken from
/// (RFC 3261 §20.11). A message sending no body states none.
pub fn describe_body(headers: &mut Vec<SipHeader>, sent: &[u8], descriptors: &[SipHeader]) {
    if sent.is_empty() {
        return;
    }
    let described = unstated(headers, descriptors.to_vec());
    headers.extend(described);
}

/// The lines of `more` whose name no line of `headers` states, in order. Its
/// cost is linear in the lines of the two.
pub(super) fn unstated(headers: &[SipHeader], more: Vec<SipHeader>) -> Vec<SipHeader> {
    let names: Vec<HeaderName> =
        headers.iter().map(|h| HeaderName::from(h.name.as_str())).collect();
    let stated: LookupSet<HeaderKey<'_>> = names.iter().map(HeaderName::key).collect();
    more.into_iter()
        .filter(|line| !stated.contains(&HeaderName::from(line.name.as_str()).key()))
        .collect()
}

/// `resp`'s body with the session description `sdp` beside it, `resp` carrying
/// none: the bytes, their media type, and the lines the relayed message states
/// to describe them. `sdp` alone where `resp` has no body, else the two framed
/// ([`sip_message::attach_parts`], RFC 5621 §3.1), `resp`'s own part described
/// as its message described it. `None` where that part cannot be framed whole.
pub fn with_description(
    resp: &SipResponse,
    sdp: &[u8],
) -> Option<(Vec<u8>, Option<MediaType>, Vec<SipHeader>)> {
    let own = resp.raw(HeaderName::ContentType).next().filter(|_| !resp.body().is_empty());
    let part = own.map(|content_type| MultipartPart {
        content_type: content_type.to_string(),
        headers: generators::body_descriptors(resp.headers())
            .into_iter()
            .map(|line| (line.name.to_string(), line.value.to_string()))
            .collect(),
        payload: resp.body().to_vec(),
    });
    let typed = self::sdp().token().to_string();
    let attached = sip_message::attach_parts(Some(&typed), &[], sdp, part.as_slice());
    if !attached.refused.is_empty() {
        return None;
    }
    let content_type = attached.content_type.as_deref().and_then(media_type);
    Some((attached.body, content_type, entity_lines(attached.headers)))
}

/// `resp`'s body with its session description left out
/// ([`sip_message::detach_description`]): the bytes, their media type, and the
/// lines the relayed message states to describe them. A part line that is no
/// entity header of the message is left out.
pub fn without_description(resp: &SipResponse) -> (Vec<u8>, Option<MediaType>, Vec<SipHeader>) {
    let content_type = resp.raw(HeaderName::ContentType).next();
    detached(content_type, &generators::body_descriptors(resp.headers()), resp.body())
}

/// The body an INVITE dialled in place of `invite` carries to make no offer:
/// `invite`'s with its session description left out
/// ([`sip_message::detach_description`]). `None` where `invite` makes no offer
/// itself, so that its whole body rides.
pub fn body_making_no_offer(invite: &SipRequest) -> Option<Body> {
    invite.sdp()?;
    let content_type = invite.raw(HeaderName::ContentType).next();
    let described = generators::body_descriptors(invite.headers());
    let (bytes, media_type, descriptors) = detached(content_type, &described, invite.body());
    Some(Body { descriptors, ..Body::own(bytes, media_type.map(|t| t.to_string())) })
}

/// `body`, typed `content_type` and leaving beside `lines`, with its session
/// description left out ([`sip_message::detach_description`]): the bytes,
/// their media type, and `lines` with the ones describing the body replaced by
/// those describing what is left. A body that is all description leaves none.
pub fn without_description_in(
    body: &[u8],
    content_type: Option<&MediaType>,
    lines: Vec<SipHeader>,
) -> (Vec<u8>, Option<MediaType>, Vec<SipHeader>) {
    let content_type = content_type.map(ToString::to_string);
    let (body, content_type, described) =
        detached(content_type.as_deref(), &generators::body_descriptors(&lines), body);
    let mut lines: Vec<SipHeader> =
        lines.into_iter().filter(|h| !generators::describes_body(h.name.as_str())).collect();
    lines.extend(described);
    (body, content_type, lines)
}

/// [`sip_message::detach_description`] on `body`, typed `content_type` and
/// described by `descriptors`, as the bytes, their media type and the lines
/// describing them.
fn detached(
    content_type: Option<&str>,
    descriptors: &[SipHeader],
    body: &[u8],
) -> (Vec<u8>, Option<MediaType>, Vec<SipHeader>) {
    let described: Vec<(String, String)> =
        descriptors.iter().map(|h| (h.name.to_string(), h.value.to_string())).collect();
    let rest = sip_message::detach_description(content_type, &described, body);
    (rest.body, rest.content_type.as_deref().and_then(media_type), entity_lines(rest.headers))
}

/// The entity headers `stated`, `(name, value)` in emission order, as the
/// lines of a message.
fn entity_lines(stated: Vec<(String, String)>) -> Vec<SipHeader> {
    let line =
        |(name, value): (String, String)| SipHeader { name: name.into(), value: value.into() };
    stated.into_iter().map(line).collect()
}

/// Whether the INVITE minted from `a_invite` under `body_override` makes an
/// offer: what `sdp()` reads of the originator's body when there is no
/// override, else of the override's bytes under their type
/// (`override_content_type`) and the disposition describing them, a
/// description beside attached parts included (RFC 5621 §3.1).
pub fn mints_offer(a_invite: &SipRequest, body_override: Option<&Body>) -> bool {
    let Some(body) = body_override else {
        return carries_sdp(a_invite);
    };
    let described = super::originate::override_descriptors(a_invite, body);
    let disposition = described
        .iter()
        .find(|(name, _)| HeaderName::ContentDisposition.matches(name))
        .map(|(_, value)| value.as_str());
    override_content_type(a_invite, body)
        .and_then(|ct| MediaType::parse(&SipStr::owned(&ct)).ok())
        .is_some_and(|ct| sip_message::sdp_range(&ct, disposition, &body.bytes).is_some())
}

#[cfg(test)]
mod tests {
    use super::carries_sdp;
    use sip_message::{compose_multipart, MultipartPart, SipMessage, SipParser, SipRequest};

    fn invite(content_type: &str, body: &[u8]) -> SipRequest {
        let head = format!(
            "INVITE sip:bob@10.0.0.2 SIP/2.0\r\nContact: <sip:fixture@192.0.2.99>\r\n\
             Via: SIP/2.0/UDP 10.0.0.1;branch=z9hG4bK1\r\n\
             From: <sip:alice@10.0.0.1>;tag=a\r\nTo: <sip:bob@10.0.0.2>\r\n\
             Call-ID: c\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\n\
             Content-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let raw = [head.as_bytes(), body].concat();
        match sip_message::parser::custom::CustomParser::new().parse(&raw).unwrap() {
            SipMessage::Request(r) => r,
            _ => panic!("expected request"),
        }
    }

    /// RFC 5621 §3.1: an INVITE whose multipart body frames a description
    /// makes an offer like one typed `application/sdp`; one framing none, or
    /// carrying no body, is a delayed offer.
    #[test]
    fn a_description_framed_in_a_multipart_body_is_an_offer() {
        let sdp = b"v=0\r\no=- 1 1 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\n\
                    m=audio 4000 RTP/AVP 8\r\n";
        assert!(carries_sdp(&invite("application/sdp", sdp)));
        let framed = compose_multipart(
            "multipart/mixed",
            &[
                MultipartPart::new("application/sdp", sdp.to_vec()),
                MultipartPart::new("application/vnd.example.indata", vec![0x77, 0x15]),
            ],
        )
        .unwrap();
        assert!(carries_sdp(&invite(&framed.content_type, &framed.body)));
        let unframed = compose_multipart(
            "multipart/mixed",
            &[MultipartPart::new("application/vnd.example.indata", vec![0x77, 0x15])],
        )
        .unwrap();
        assert!(!carries_sdp(&invite(&unframed.content_type, &unframed.body)));
        assert!(!carries_sdp(&invite("application/sdp", b"")));
    }
}
