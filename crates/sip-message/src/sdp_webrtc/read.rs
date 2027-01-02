//! The reader of a WebRTC endpoint's description, and its judgement as an
//! offer or an answer.

use std::net::{IpAddr, SocketAddr};

use super::{Candidate, Fingerprint, Format, Hash, IceCredentials, Refused, Setup, WebrtcStream};
use crate::sdp_address::{attribute, attributes_of, multiplexes};
use crate::sdp_doc::{extract_direction, extract_fmtps, extract_rtpmaps, parse_sdp_body};
use crate::sdp_doc::{MediaLine, SdpDoc};

pub(super) const PROFILE: &str = "UDP/TLS/RTP/SAVPF";

/// The stream `sdp` offers. Any `setup` but `holdconn` is taken of it, as
/// RFC 8842 §5.3 asks of an answerer.
pub fn read_offer(sdp: &[u8]) -> Result<WebrtcStream, Refused> {
    read_stream(sdp)
}

/// The stream `sdp` answers, to an offer of the `formats` and the `mid`
/// given: a format it states is one offered (RFC 3264 §6.1), under the same
/// number, and its `mid`, where it states one, is the offer's (RFC 5888 §9.1).
pub fn read_answer(sdp: &[u8], formats: &[Format], mid: &str) -> Result<WebrtcStream, Refused> {
    let stream = read_stream(sdp)?;
    if stream.setup == Setup::ActPass {
        return Err(Refused::Setup);
    }
    if stream.mid.as_deref().is_some_and(|own| own != mid) {
        return Err(Refused::Mid);
    }
    let is_offered = |own: &Format| formats.iter().any(|offered| offered.number == own.number);
    if stream.formats.iter().all(is_offered) {
        Ok(stream)
    } else {
        Err(Refused::Formats)
    }
}

/// The stream `sdp` states, judged as neither an offer nor an answer. An
/// attribute the stream does not state is the session's where it may stand
/// there (RFC 8839 §5.4, RFC 8122 §5, RFC 4145 §4).
pub fn read_stream(sdp: &[u8]) -> Result<WebrtcStream, Refused> {
    let doc = parse_sdp_body(sdp).ok_or(Refused::NoStream)?;
    let media = match doc.media.as_slice() {
        [media] => media,
        [] => return Err(Refused::NoStream),
        _ => return Err(Refused::SeveralStreams),
    };
    let port = media.port.and_then(|port| u16::try_from(port).ok()).ok_or(Refused::NoStream)?;
    if !media.r#type.eq_ignore_ascii_case("audio") {
        return Err(Refused::NoStream);
    }
    if port == 0 {
        return Err(Refused::Rejected);
    }
    if !media.transport.eq_ignore_ascii_case(PROFILE) {
        return Err(Refused::Profile);
    }
    if !multiplexes(media) {
        return Err(Refused::RtcpMux);
    }
    let inherited = |name| attribute(media, name).or(session(&doc, name));
    let (ufrag, pwd) = (inherited("ice-ufrag"), inherited("ice-pwd"));
    let ice = ufrag.zip(pwd).and_then(|(ufrag, pwd)| IceCredentials::new(ufrag, pwd));
    let mid = mid(media)?;
    Ok(WebrtcStream {
        ice: ice.ok_or(Refused::Ice)?,
        lite: session(&doc, "ice-lite").is_some(),
        options: options(&doc, media),
        candidates: attributes_of(&media.attributes, "candidate").filter_map(candidate).collect(),
        fingerprint: fingerprint(&doc, media)?,
        setup: inherited("setup").and_then(setup).ok_or(Refused::Setup)?,
        tls_id: tls_id(media)?,
        bundled: mid.as_deref().is_some_and(|mid| is_bundled(&doc, mid)),
        mid,
        formats: formats(media)?,
        direction: extract_direction(&doc, media),
    })
}

/// The value of the session-level attribute `name`.
fn session<'a>(doc: &'a SdpDoc, name: &str) -> Option<&'a str> {
    attributes_of(&doc.attributes, name).next()
}

fn options(doc: &SdpDoc, media: &MediaLine) -> Vec<String> {
    [&doc.attributes, &media.attributes]
        .into_iter()
        .flat_map(|attributes| attributes_of(attributes, "ice-options"))
        .flat_map(crate::whitespace::split)
        .map(str::to_owned)
        .collect()
}

/// The candidate `value` states, where it is one of [`Candidate`]'s kind.
fn candidate(value: &str) -> Option<Candidate> {
    let mut fields = crate::whitespace::split(value);
    let mut next = || fields.next();
    let (foundation, component, transport) = (next()?, next()?, next()?);
    let (priority, ip, port) = (next()?, next()?, next()?);
    let is_host = (next()?, next()?) == ("typ", "host");
    let is_ice = |b: u8| b.is_ascii_alphanumeric() || b == b'+' || b == b'/';
    let is_foundation = (1..=32).contains(&foundation.len()) && foundation.bytes().all(is_ice);
    let is_served = is_host && component == "1" && transport.eq_ignore_ascii_case("UDP");
    let at = SocketAddr::new(ip.parse::<IpAddr>().ok()?, port.parse().ok()?);
    let priority = priority.parse().ok()?;
    (is_foundation && is_served).then(|| Candidate {
        foundation: foundation.to_owned(),
        priority,
        at,
    })
}

/// The fingerprint of the one certificate stated, by the preferred hash
/// function of those stated and served.
fn fingerprint(doc: &SdpDoc, media: &MediaLine) -> Result<Fingerprint, Refused> {
    let stated = |attributes| attributes_of(attributes, "fingerprint").collect::<Vec<_>>();
    let own = stated(&media.attributes);
    let lines = if own.is_empty() { stated(&doc.attributes) } else { own };
    let mut served = Vec::new();
    for line in lines {
        let (name, octets) = line.split_once(' ').ok_or(Refused::Fingerprint)?;
        let Some(hash) = Hash::ALL.into_iter().find(|h| name.eq_ignore_ascii_case(h.name())) else {
            continue;
        };
        let octets = crate::whitespace::trim(octets);
        let is_hex = |pair: &str| pair.len() == 2 && pair.bytes().all(|b| b.is_ascii_hexdigit());
        if octets.split(':').count() != hash.octets() || !octets.split(':').all(is_hex) {
            return Err(Refused::Fingerprint);
        }
        served.push(Fingerprint { hash, octets: octets.to_ascii_uppercase() });
    }
    let preferred = served.iter().min_by_key(|one| one.hash).ok_or(Refused::Fingerprint)?;
    let is_other = |one: &&Fingerprint| one.hash == preferred.hash && *one != preferred;
    if served.iter().any(|one| is_other(&one)) {
        return Err(Refused::SeveralCertificates);
    }
    Ok(preferred.clone())
}

fn setup(value: &str) -> Option<Setup> {
    [Setup::ActPass, Setup::Active, Setup::Passive]
        .into_iter()
        .find(|setup| value.eq_ignore_ascii_case(setup.token()))
}

fn tls_id(media: &MediaLine) -> Result<Option<String>, Refused> {
    let Some(value) = attribute(media, "tls-id") else { return Ok(None) };
    let is_char = |b: u8| b.is_ascii_alphanumeric() || b"+/-_".contains(&b);
    if (20..=255).contains(&value.len()) && value.bytes().all(is_char) {
        Ok(Some(value.to_owned()))
    } else {
        Err(Refused::TlsId)
    }
}

/// The stream's `mid`, a token (RFC 5888 §4).
fn mid(media: &MediaLine) -> Result<Option<String>, Refused> {
    let Some(value) = attribute(media, "mid") else { return Ok(None) };
    let is_char = |b: u8| b.is_ascii_graphic() && !b"\"(),/:;<=>?@[\\]".contains(&b);
    if (1..=255).contains(&value.len()) && value.bytes().all(is_char) {
        Ok(Some(value.to_owned()))
    } else {
        Err(Refused::Mid)
    }
}

/// Whether a BUNDLE group of the session holds `mid`.
fn is_bundled(doc: &SdpDoc, mid: &str) -> bool {
    attributes_of(&doc.attributes, "group").any(|group| {
        let mut fields = crate::whitespace::split(group);
        fields.next() == Some("BUNDLE") && fields.any(|tag| tag == mid)
    })
}

/// The stream's formats, a number listed twice once.
fn formats(media: &MediaLine) -> Result<Vec<Format>, Refused> {
    let (encodings, parameters) = (extract_rtpmaps(media), extract_fmtps(media));
    let mut formats: Vec<Format> = Vec::new();
    for listed in &media.formats {
        let number = listed.parse().ok().filter(|n| *n < 128).ok_or(Refused::Formats)?;
        if formats.iter().any(|format| format.number == number) {
            continue;
        }
        let of = |stated: &[(String, String)]| {
            stated.iter().find(|(format, _)| format == listed).map(|(_, value)| value.clone())
        };
        let encoding = of(&encodings).or_else(|| match number {
            0 => Some("PCMU/8000".to_owned()),
            8 => Some("PCMA/8000".to_owned()),
            _ => None,
        });
        let format = Format { number, encoding, parameters: of(&parameters) };
        let is_line = |text: &String| text.bytes().all(|b| (b' '..=b'~').contains(&b));
        if ![&format.encoding, &format.parameters].into_iter().flatten().all(is_line) {
            return Err(Refused::Formats);
        }
        formats.push(format);
    }
    (!formats.is_empty()).then_some(formats).ok_or(Refused::Formats)
}
