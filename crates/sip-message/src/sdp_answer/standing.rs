//! Whether a description answers an offer as it stands (RFC 3264 §6).

use super::answer_direction;
use crate::sdp_doc::{extract_cryptos, extract_direction, parse_sdp_body, MediaLine, SdpDoc};

/// Whether `held`, the description the sender of `offer` holds, answers that
/// offer byte for byte, whichever party offered when `held` was settled: the
/// offer's streams one for one, a rejected one rejected, each in a direction
/// the offer admits (§6.1), keyed by at most one of its keys (RFC 4568 §5.1.2),
/// multiplexing RTCP only where it does (RFC 5761 §5.1.1), and leaving no
/// connection role open (RFC 4145 §4.1). Formats are not compared: an answer
/// may list more than the offer.
pub fn answers_as_it_stands(offer: &[u8], held: &[u8]) -> bool {
    let (Some(offer), Some(held)) = (parse_sdp_body(offer), parse_sdp_body(held)) else {
        return false;
    };
    offer.media.len() == held.media.len()
        && !open_role(&held.attributes)
        && offer.media.iter().zip(&held.media).all(|(o, h)| stream_answers((&offer, o), (&held, h)))
}

fn stream_answers(
    (offer, offered): (&SdpDoc, &MediaLine),
    (held_doc, held): (&SdpDoc, &MediaLine),
) -> bool {
    let kind = |m: &MediaLine| (m.r#type.to_ascii_lowercase(), m.transport.to_ascii_lowercase());
    if kind(offered) != kind(held) {
        return false;
    }
    if held.port == Some(0) {
        return true;
    }
    let direction = extract_direction(held_doc, held);
    let muxes = |m: &MediaLine| m.attributes.iter().any(|a| a == "rtcp-mux");
    offered.port != Some(0)
        && answer_direction(direction, extract_direction(offer, offered)) == direction
        && keyed_by_the_offer(offered, held)
        && (muxes(offered) || !muxes(held))
        && !open_role(&held.attributes)
}

/// Whether `held` states none of SDES keys where `offered` states none, and
/// where it states some, one under a tag and suite of theirs.
fn keyed_by_the_offer(offered: &MediaLine, held: &MediaLine) -> bool {
    let offered = extract_cryptos(offered);
    match extract_cryptos(held).as_slice() {
        [] => offered.is_empty(),
        [(tag, suite, _)] => {
            offered.iter().any(|(t, s, _)| t == tag && s.eq_ignore_ascii_case(suite))
        }
        _ => false,
    }
}

/// Whether `attributes` leave the connection's role to the other party.
fn open_role(attributes: &[String]) -> bool {
    attributes.iter().any(|a| a.eq_ignore_ascii_case("setup:actpass"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn described(media: &str) -> String {
        format!("v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n{media}")
    }

    fn answers(offer: &str, held: &str) -> bool {
        answers_as_it_stands(described(offer).as_bytes(), described(held).as_bytes())
    }

    const AUDIO: &str = "m=audio 4000 RTP/AVP 8\r\n";

    #[test]
    fn a_description_of_the_same_streams_answers() {
        assert!(answers(AUDIO, "m=audio 6000 RTP/AVP 0 8\r\n"));
        assert!(answers(AUDIO, "m=audio 0 RTP/AVP 8\r\n"));
        for other in [
            "m=video 6000 RTP/AVP 8\r\n",
            "m=audio 6000 RTP/SAVP 8\r\n",
            "m=audio 6000 RTP/AVP 8\r\nm=video 0 RTP/AVP 96\r\n",
        ] {
            assert!(!answers(AUDIO, other), "{other}");
        }
        assert!(!answers("m=audio 0 RTP/AVP 8\r\n", AUDIO), "a rejected stream stays so");
        assert!(!answers_as_it_stands(b"", b""));
    }

    /// RFC 3264 §6.1.
    #[test]
    fn a_direction_answers_the_one_the_offer_admits() {
        let of = |direction: &str| format!("{AUDIO}a={direction}\r\n");
        let both = |offer: &str, held: &str| answers(&of(offer), &of(held));
        let all = ["sendrecv", "sendonly", "recvonly", "inactive"];
        let taken = |offer: &str| all.map(|held| both(offer, held));
        assert_eq!(taken("sendrecv"), [true; 4]);
        assert_eq!(taken("sendonly"), [false, false, true, true]);
        assert_eq!(taken("recvonly"), [false, true, false, true]);
        assert_eq!(taken("inactive"), [false, false, false, true]);
        let session = described(AUDIO).replace("t=0 0\r\n", "t=0 0\r\na=sendonly\r\n");
        assert!(!answers_as_it_stands(session.as_bytes(), described(AUDIO).as_bytes()));
    }

    #[test]
    fn a_secured_stream_answers_with_one_key_of_the_offers() {
        let keyed = |tags: &[u8]| {
            let key = |tag| format!("a=crypto:{tag} AES_CM_128_HMAC_SHA1_80 inline:k\r\n");
            tags.iter().fold("m=audio 4000 RTP/SAVP 8\r\n".to_string(), |m, tag| m + &key(tag))
        };
        assert!(answers(&keyed(&[1, 2]), &keyed(&[2])));
        for held in [&[][..], &[3], &[1, 2]] {
            assert!(!answers(&keyed(&[1, 2]), &keyed(held)), "{held:?}");
        }
        assert!(!answers(&keyed(&[]), &keyed(&[1])));
    }

    #[test]
    fn what_only_an_offer_states_does_not_answer() {
        let stating = |attribute: &str| format!("{AUDIO}a={attribute}\r\n");
        assert!(!answers(AUDIO, &stating("rtcp-mux")));
        assert!(answers(&stating("rtcp-mux"), &stating("rtcp-mux")));
        assert!(!answers(&stating("setup:actpass"), &stating("setup:actpass")));
        assert!(answers(&stating("setup:actpass"), &stating("setup:active")));
    }
}
