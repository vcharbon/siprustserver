//! What a session with a WebRTC side adds to a request, the descriptions of
//! its party, what a reply grants it, and that no password shows in a print.
//! Then the double's WebRTC side, in the ways the relay was seen to fail one.

use std::time::Duration;

use rtpengine_ng::bencode::{decode, Dict, Value};
use rtpengine_ng::frame;
use rtpengine_ng::reply::{outcome, Outcome, ReplyError};
use rtpengine_ng::secured::{self, Profile};
use rtpengine_ng::testkit::Relay;
use rtpengine_ng::webrtc::{granted, of_nobody, of_party, Granted, Kind, Party};
use rtpengine_ng::{Direction, Request, Side};
use sip_message::sdp_webrtc::{read_stream, DtlsRole, Refused, Setup, WebrtcStream};

const SESSION: &str = "example-1";
const PWD: &str = "fictitiousPassword4tests";

/// A party of the credentials `ufrag` and the certificate of `octet`s.
fn party(ufrag: &str, octet: &str) -> WebrtcStream {
    let sdp = format!(
        "v=0\r\no=- 1 1 IN IP4 192.0.2.61\r\ns=-\r\nt=0 0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 0\r\n\
         a=rtcp-mux\r\na=setup:active\r\na=ice-ufrag:{ufrag}\r\na=ice-pwd:{PWD}\r\n\
         a=fingerprint:sha-256 {}\r\n",
        [octet; 32].join(":")
    );
    read_stream(sdp.as_bytes()).expect("a WebRTC stream")
}

fn described(party: &WebrtcStream, tls_id: &str, in_offer: bool) -> String {
    let party = Party {
        ice: &party.ice,
        role: DtlsRole::Client,
        fingerprint: &party.fingerprint,
        tls_id,
        direction: Direction::RecvOnly,
    };
    of_party(&party, in_offer).to_string()
}

#[test]
fn a_request_states_the_kind_of_the_side_it_goes_to() {
    let toward = |kind| {
        let answer = Request::answer(SESSION, Side::Callee, "SDP", false).facing(kind);
        String::from_utf8(answer.body()).unwrap()
    };
    let common = "7:call-id9:example-17:command6:answer17:endpoint-learning3:off\
                  5:flagsl13:port latching13:strict sourcee8:from-tag6:caller";
    assert_eq!(
        toward(Kind::Webrtc),
        format!(
            "d4:DTLS7:passive3:ICEl5:forcee4:SDESl3:offe{common}8:rtcp-muxl5:offer7:requiree\
             3:sdp3:SDP6:to-tag6:callee18:transport protocol17:UDP/TLS/RTP/SAVPFe"
        )
    );
    assert_eq!(
        toward(Kind::Plain),
        format!(
            "d4:DTLS7:passive3:ICEl6:removee4:SDESl3:offe{common}8:rtcp-muxl5:demuxe\
             3:sdp3:SDP6:to-tag6:callee18:transport protocol7:RTP/AVPe"
        )
    );
}

#[test]
fn a_party_is_described_with_its_association_and_by_an_offer_with_every_dynamic_number() {
    let statics = "0 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18";
    let expected = |types: &str| {
        format!(
            "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nc=IN IP4 0.0.0.0\r\nt=0 0\r\n\
             m=audio 9 UDP/TLS/RTP/SAVPF {types}\r\na=rtcp-mux\r\na=ice-ufrag:fIcT\r\n\
             a=ice-pwd:{PWD}\r\na=ice-options:trickle\r\na=fingerprint:sha-256 {}\r\n\
             a=setup:active\r\na=tls-id:association-of-the-party\r\na=recvonly\r\n",
            ["2E"; 32].join(":")
        )
    };
    let party = party("fIcT", "2E");
    assert_eq!(described(&party, "association-of-the-party", false), expected(statics));
    let dynamic: Vec<String> = (96..128).map(|number| number.to_string()).collect();
    let all = format!("{statics} {}", dynamic.join(" "));
    assert_eq!(described(&party, "association-of-the-party", true), expected(&all));
}

#[test]
fn the_placeholder_is_a_webrtc_side_open_to_either_role() {
    let nobody = read_stream(of_nobody().as_bytes()).expect("a WebRTC stream");
    assert_eq!((nobody.setup, nobody.tls_id), (Setup::ActPass, None));
    assert_eq!(nobody.formats.len(), 49, "17 static types and 32 dynamic numbers");
}

fn read<T>(body: &str, read: impl Fn(&Dict<'_>) -> T) -> T {
    let Value::Dict(body) = decode(body.as_bytes()).unwrap() else { panic!("a dictionary") };
    read(&body)
}

#[test]
fn a_reply_grants_a_webrtc_side_whole_or_not_at_all() {
    let sdp = format!(
        "v=0\r\no=- 1 1 IN IP4 192.0.2.7\r\ns=-\r\nt=0 0\r\n\
         m=audio 30000 UDP/TLS/RTP/SAVPF 0 96\r\nc=IN IP4 192.0.2.7\r\na=rtcp-mux\r\n\
         a=setup:passive\r\na=fingerprint:sha-256 {}\r\na=tls-id:0123456789abcdef0123\r\n\
         a=ice-ufrag:fIcT\r\na=ice-pwd:{PWD}\r\n\
         a=candidate:one 1 UDP 1 192.0.2.7 30000 typ host\r\n",
        ["1F"; 32].join(":")
    );
    let of = |sdp: &str| -> Result<Granted, ReplyError> {
        read(&format!("d3:sdp{}:{sdp}6:result2:oke", sdp.len()), granted)
    };
    let whole = of(&sdp).expect("a grant");
    assert_eq!(whole.at, "192.0.2.7:30000".parse().unwrap());
    assert_eq!((whole.ice.ufrag(), whole.ice.pwd()), ("fIcT", PWD));
    assert_eq!((whole.setup, whole.tls_id.as_str()), (Setup::Passive, "0123456789abcdef0123"));
    assert!(!format!("{whole:?}").contains(PWD), "{whole:?}");
    let without = |line: &str| of(&sdp.replace(line, ""));
    assert_eq!(without("a=rtcp-mux\r\n"), Err(ReplyError::Webrtc(Refused::RtcpMux)));
    assert_eq!(without(&format!("a=ice-pwd:{PWD}\r\n")), Err(ReplyError::Webrtc(Refused::Ice)));
    assert_eq!(without("a=tls-id:0123456789abcdef0123\r\n"), Err(ReplyError::Missing("tls-id")));
    assert_eq!(of(&sdp.replace("30000 typ", "30002 typ")), Err(ReplyError::NoCandidate));
}

#[test]
fn no_request_prints_a_password() {
    let sdp = described(&party("fIcT", "2E"), "association-of-the-party", true);
    let request = Request::offer_within(SESSION, Side::Caller, &sdp, false).facing(Kind::Plain);
    assert!(!format!("{request:?}").contains(PWD), "{request:?}");
}

#[test]
fn a_reason_is_cut_where_it_quotes_a_password() {
    let quoting = format!("Bad line: a=ice-pwd:{PWD}");
    let refused = format!("d12:error-reason{}:{quoting}6:result5:errore", quoting.len());
    read(&refused, |body| assert_eq!(outcome(body), Ok(Outcome::Error("Bad line: a="))));
}

/// The double, asked under a cookie of its own each time.
#[derive(Default)]
struct Asked {
    relay: Relay,
    cookies: u32,
}

impl Asked {
    fn ask(&mut self, request: Request, toward: Kind) -> Option<Granted> {
        self.cookies += 1;
        let datagram = frame::write(&format!("n.{}", self.cookies), &request.facing(toward).body());
        let reply = self.relay.answer(Duration::ZERO, &datagram).expect("a reply");
        granted(&frame::read(&reply).expect("a frame").body).ok()
    }

    /// The opening of a session whose callee side is the WebRTC one, its second
    /// command an `offer` or an `answer`; what its first reply grants.
    fn opened(is_offer: bool) -> (Self, Granted) {
        let mut asked = Self::default();
        let nobody = secured::of_nobody(Profile::Avp, Direction::SendRecv);
        let first = Request::offer(SESSION, &nobody, None, true);
        let granted = asked.ask(first, Kind::Webrtc).expect("a WebRTC side");
        let second = match is_offer {
            true => Request::offer_within(SESSION, Side::Callee, &of_nobody(), true),
            false => Request::answer(SESSION, Side::Callee, &of_nobody(), true),
        };
        asked.ask(second, Kind::Plain);
        (asked, granted)
    }

    fn party(&mut self, sdp: &str, is_offer: bool) {
        let request = match is_offer {
            true => Request::offer_within(SESSION, Side::Callee, sdp, false),
            false => Request::answer(SESSION, Side::Callee, sdp, false),
        };
        self.ask(request, Kind::Plain);
    }

    /// What the relay grants the WebRTC side, read by stating the plain one.
    fn granted(&mut self) -> Granted {
        let nobody = secured::of_nobody(Profile::Avp, Direction::SendRecv);
        let request = Request::answer(SESSION, Side::Caller, &nobody, true);
        self.ask(request, Kind::Webrtc).expect("a WebRTC side")
    }
}

#[test]
fn a_side_opened_by_an_answer_moves_once_its_party_is_stated_and_by_an_offer_does_not() {
    for is_offer in [true, false] {
        let (mut asked, before) = Asked::opened(is_offer);
        asked.party(&described(&party("fIcT", "2E"), "association-of-the-party", false), false);
        let after = asked.granted();
        assert_eq!(after.at == before.at, is_offer);
        assert_eq!(after.ice == before.ice, is_offer);
    }
}

#[test]
fn a_handshake_before_the_party_is_stated_fails_for_good() {
    let stated = party("fIcT", "2E");
    let fingerprint = stated.fingerprint.to_string();
    for is_early in [false, true] {
        let (mut asked, _) = Asked::opened(true);
        if is_early {
            assert!(!asked.relay.handshake(SESSION, Side::Callee, &fingerprint));
        }
        asked.party(&described(&stated, "association-of-the-party", false), false);
        assert_eq!(asked.relay.handshake(SESSION, Side::Callee, &fingerprint), !is_early);
        assert_eq!(asked.relay.is_secured(SESSION, Side::Callee), !is_early);
    }
}

#[test]
fn a_handshake_refused_to_a_stated_party_is_over_with_the_next_certificate() {
    let (first, next) = (party("fIcT", "2E"), party("oThEr", "3D"));
    let fingerprint = next.fingerprint.to_string();
    let (mut asked, _) = Asked::opened(true);
    asked.party(&described(&first, "association-of-the-party", false), false);
    assert!(!asked.relay.handshake(SESSION, Side::Callee, &fingerprint));
    asked.party(&described(&next, "association-of-another", true), true);
    assert!(asked.relay.handshake(SESSION, Side::Callee, &fingerprint));
}

#[test]
fn an_ice_restart_is_taken_from_an_offer_and_keeps_the_association_of_a_constant_tls_id() {
    let (first, next) = (party("fIcT", "2E"), party("nExT", "2E"));
    let kept = "association-of-the-party";
    for (tls_id, is_offer) in [(kept, true), (kept, false), ("another-association-", true)] {
        let (mut asked, before) = Asked::opened(true);
        asked.party(&described(&first, kept, false), false);
        asked.relay.handshake(SESSION, Side::Callee, &first.fingerprint.to_string());
        asked.party(&described(&next, tls_id, is_offer), is_offer);
        let after = asked.granted();
        assert_eq!(after.at, before.at);
        assert_eq!(after.ice != before.ice, is_offer, "{tls_id}");
        assert_eq!(asked.relay.is_secured(SESSION, Side::Callee), tls_id == kept, "{tls_id}");
    }
}
