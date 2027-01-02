//! The WebRTC side of the double: the relay's ICE identity and DTLS
//! association on it, and what each description of its party does to both.

use sip_message::sdp_webrtc::{read_stream, DtlsRole, Setup, WebrtcStream};
use sip_message::SdpDirection;

use super::{Case, Held};
use crate::description::{of_stream, Direction, Stream};
use crate::secured::Profile;
use crate::webrtc::{flowing, of_nobody, of_party, Kind, Party};
use crate::{Request, Side};

/// The address the double's candidates name.
const AT: &str = "192.0.2.7";

/// How far the DTLS association of a side is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Association {
    /// The relay waits for a handshake.
    #[default]
    Awaited,
    Up,
    /// A certificate was refused: no later handshake is taken until the party
    /// stated has another.
    Failed,
}

/// The relay's agent on a WebRTC side.
#[derive(Debug, Clone, Default)]
pub(super) struct Agent {
    /// The number its `ufrag` and password are made from.
    identity: u32,
    /// The number its `tls-id` is made from.
    association: u32,
    state: Association,
    party: Option<WebrtcStream>,
    /// Whether the session was opened by an `offer` then an `answer`.
    pub(super) is_unsettled: bool,
}

impl Agent {
    /// An agent drawn by `drawn`, the count of what the relay drew.
    pub(super) fn new(drawn: &mut u32) -> Self {
        Self { identity: draw(drawn), association: draw(drawn), ..Self::default() }
    }

    /// This agent under another identity, settled.
    pub(super) fn redrawn(self, drawn: &mut u32) -> Self {
        Self { identity: draw(drawn), is_unsettled: false, ..self }
    }

    /// Takes the party `sdp` describes, by an `offer` or an `answer`.
    pub(super) fn hear(&mut self, sdp: &str, is_offer: bool, drawn: &mut u32) {
        let Ok(mut told) = read_stream(sdp.as_bytes()) else { return };
        let Some(before) = self.party.take() else {
            self.party = Some(told);
            return;
        };
        let is_first = is_placeholder(&before);
        let is_restart = before.ice != told.ice && !is_first;
        if is_restart && is_offer {
            self.identity = draw(drawn);
        }
        if is_restart && !is_offer {
            told.ice = before.ice;
        }
        let is_recertified = before.fingerprint != told.fingerprint;
        let is_renewed = match (&before.tls_id, &told.tls_id) {
            _ if is_recertified => true,
            (Some(before), now) => now.as_ref() != Some(before),
            (None, Some(_)) => false,
            (None, None) => is_restart && is_offer,
        };
        if is_renewed {
            self.association = draw(drawn);
            let is_over = is_recertified && !is_first;
            if self.state == Association::Up || is_over {
                self.state = Association::Awaited;
            }
        }
        self.party = Some(told);
    }

    /// A handshake with the certificate of `fingerprint`; whether it is taken.
    pub(super) fn handshake(&mut self, fingerprint: &str) -> bool {
        let is_known = |party: &WebrtcStream| party.fingerprint.to_string() == fingerprint;
        let is_taken =
            self.state != Association::Failed && self.party.as_ref().is_some_and(is_known);
        self.state = if is_taken { Association::Up } else { Association::Failed };
        is_taken
    }

    pub(super) fn is_up(&self) -> bool {
        self.state == Association::Up
    }

    /// The attributes of the side's description, its stream at `port`.
    pub(super) fn attributes(&self, port: u16) -> String {
        let party = self.party.as_ref().filter(|party| !is_placeholder(party));
        let setup = party.map_or(Setup::ActPass, |party| party.role().other().setup());
        let Self { identity, association, .. } = self;
        let fingerprint = ["1F"; 32].join(":");
        format!(
            "a=rtcp-mux\r\na=setup:{}\r\na=fingerprint:sha-256 {fingerprint}\r\n\
             a=tls-id:{association:032x}\r\na=ice-ufrag:relay{identity:04}\r\n\
             a=ice-pwd:relayPasswordOfTests{identity:04}\r\n\
             a=candidate:double1 1 UDP 2130706431 {AT} {port} typ host\r\n",
            setup.token(),
        )
    }
}

fn draw(drawn: &mut u32) -> u32 {
    *drawn = drawn.wrapping_add(1);
    *drawn
}

/// Whether `party` is that of [`of_nobody`].
fn is_placeholder(party: &WebrtcStream) -> bool {
    let digits = party.fingerprint.to_string();
    digits.trim_start_matches("sha-256 ").bytes().all(|byte| byte == b'0' || byte == b':')
}

/// Marks the sides of a session its `own` side, which sent no `offer`, answers
/// by a placeholder.
pub(super) fn unsettle(own: &mut Held, toward: &mut Held) {
    if own.has_offered {
        return;
    }
    for side in [own, toward] {
        if let Some(agent) = &mut side.agent {
            agent.is_unsettled = true;
        }
    }
}

/// The case of a session whose WebRTC side is `place`: opened, its party then
/// the plain one stated, an ICE restart, another party in its place, of the
/// DTLS server's role, the release. The plain one is stated after each.
pub(super) fn case(name: &'static str, session: &str, place: Side) -> Case {
    let other = place.other();
    let party = |ufrag: &str, octet: &str, role, is_offer: bool| {
        let sdp = [
            "v=0\r\no=- 1 1 IN IP4 192.0.2.61\r\ns=-\r\nt=0 0\r\n",
            "m=audio 9 UDP/TLS/RTP/SAVPF 0\r\na=rtcp-mux\r\na=setup:active\r\n",
            &format!("a=ice-ufrag:{ufrag}\r\na=ice-pwd:fictitiousPassword4tests\r\n"),
            &format!("a=fingerprint:sha-256 {}\r\n", [octet; 32].join(":")),
        ];
        let Ok(stream) = read_stream(sdp.concat().as_bytes()) else { return String::new() };
        let party = Party {
            ice: &stream.ice,
            role,
            fingerprint: &stream.fingerprint,
            tls_id: &format!("association-of-party-{octet}"),
            direction: flowing(SdpDirection::SendRecv),
        };
        of_party(&party, is_offer).to_string()
    };
    let rtp = std::net::SocketAddr::from(([192, 0, 2, 62], 16_000));
    let plain = of_stream(&Stream { rtp, rtcp: None, direction: Direction::SendRecv });
    let placeholder = |side| match side == place {
        true => of_nobody(),
        false => crate::secured::of_nobody(Profile::Avp, Direction::SendRecv),
    };
    let kind = |side| if side == place { Kind::Webrtc } else { Kind::Plain };
    let (caller, callee) = (placeholder(Side::Caller), placeholder(Side::Callee));
    let answer = |side: Side, sdp: &str| {
        Request::answer(session, side, sdp, false).facing(kind(side.other()))
    };
    let (client, server) = (DtlsRole::Client, DtlsRole::Server);
    let offer = |sdp: &str| Request::offer_within(session, place, sdp, false).facing(Kind::Plain);
    let requests = [
        Request::offer(session, &caller, None, true).facing(kind(Side::Callee)),
        Request::offer_within(session, Side::Callee, &callee, true).facing(kind(Side::Caller)),
        answer(place, &party("fIcT", "2E", client, false)),
        answer(other, &plain),
        offer(&party("nExT", "2E", client, true)),
        answer(other, &plain),
        offer(&party("oThEr", "3D", server, true)),
        answer(other, &plain),
        Request::delete(session),
    ];
    Case { name, requests: (1..).zip(requests.iter().map(Request::body)).collect() }
}
