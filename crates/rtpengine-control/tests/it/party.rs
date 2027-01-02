//! A WebRTC party: its descriptions, and what it reads of the relay's.

use rtpengine_control::{Answering, WebrtcSession};
use sip_message::sdp_webrtc::{read_answer, read_offer, Format, Law, WebrtcStream};
use sip_message::SdpDirection;

pub const PWD: &str = "fictitiousPassword4tests";

/// A party as it describes itself.
#[derive(Debug, Clone)]
pub struct Endpoint {
    pub ufrag: &'static str,
    /// The octet its fingerprint is made of.
    pub octet: &'static str,
    pub setup: &'static str,
    pub direction: &'static str,
    /// What else its session states, each line ended.
    pub session: &'static str,
    /// What else its stream states, each line ended.
    pub media: &'static str,
}

/// The party of the tests, offering.
pub const PARTY: Endpoint = Endpoint {
    ufrag: "fIcT",
    octet: "2E",
    setup: "actpass",
    direction: "sendrecv",
    session: "",
    media: "",
};

impl Endpoint {
    pub fn fingerprint(&self) -> String {
        format!("sha-256 {}", [self.octet; 32].join(":"))
    }

    pub fn described(&self) -> String {
        let Self { ufrag, setup, direction, session, media, .. } = self;
        format!(
            "v=0\r\no=- 4611731400430051336 2 IN IP4 192.0.2.61\r\ns=-\r\nt=0 0\r\n{session}\
             a=group:BUNDLE 0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 0 8 126\r\nc=IN IP4 0.0.0.0\r\n\
             a=ice-ufrag:{ufrag}\r\na=ice-pwd:{PWD}\r\na=ice-options:trickle\r\n\
             a=fingerprint:{}\r\na=setup:{setup}\r\na=mid:0\r\na={direction}\r\na=rtcp-mux\r\n\
             {media}a=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\n\
             a=rtpmap:126 telephone-event/8000\r\n",
            self.fingerprint()
        )
    }

    pub fn offer(&self) -> WebrtcStream {
        read_offer(self.described().as_bytes()).expect("an offer")
    }

    /// Its answer, of the formats of [`formats`].
    pub fn answer(&self) -> WebrtcStream {
        let sdp = self.described().replace("SAVPF 0 8 126", "SAVPF 0 126");
        read_answer(sdp.as_bytes(), &formats(), "0").expect("an answer")
    }

    /// The party offers to `session`, which takes it: what it is answered.
    pub async fn offers(&self, session: &mut WebrtcSession) -> Answered {
        let answering = session.party_offered(&self.offer()).await.expect("an answer");
        Answered::new(answering)
    }
}

/// PCMU and the events under the party's numbers.
pub fn formats() -> Vec<Format> {
    vec![Law::Pcmu.format(), Format::events(126)]
}

/// The answer the party is given.
pub struct Answered {
    pub text: String,
    pub stream: WebrtcStream,
}

impl Answered {
    fn new(answering: Answering) -> Self {
        let sdp = answering.write(&formats(), SdpDirection::SendRecv);
        let stream = read_answer(&sdp, &formats(), "0").expect("an answer that reads");
        Self { text: String::from_utf8(sdp).unwrap(), stream }
    }

    pub fn origin(&self) -> &str {
        self.text.lines().find(|line| line.starts_with("o=")).unwrap()
    }
}
