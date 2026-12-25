//! The one answer to a refused new INVITE, whatever rung refused it: the bare
//! 503, with a To-tag derived from the request, so every copy of one INVITE
//! draws the same bytes (RFC 3261 §8.2.7), and no `Retry-After` and no
//! `Reason` (ADR-0037 item 3). A rung ahead of any transaction sends it
//! statelessly and remembers the refusal in the node's memo
//! ([`InviteRefusals`]); a rung behind the INVITE server transaction sends it
//! through that transaction, which absorbs retransmissions and the ACK.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use sip_message::generators::{
    generate_response, CapabilitySet, GenerateError, GenerateResponseOpts,
};
use sip_message::types::SipHeader;
use sip_message::{SipRequest, SipResponse};
use sip_txn::{IdGen, InviteRefusals, StatelessTagger};
use std::sync::OnceLock;

/// The worker's refusals of new INVITEs: the renderer every rung answers
/// with, the memo the stateless rungs share, and the switch the event-queue
/// gate sets while it refuses, which those rungs read. Clone shares all three.
#[derive(Clone)]
pub struct Refusals {
    render: Arc<Render>,
    memo: InviteRefusals,
    gate_refusing: Arc<AtomicBool>,
}

struct Render {
    tagger: StatelessTagger,
    /// The deployment's advertisement for a minted 503, stated once by the
    /// core that serves under these refusals ([`Refusals::advertise`]).
    advertisement: OnceLock<Vec<SipHeader>>,
}

impl Render {
    /// The 503 refusing `req`.
    fn answer(&self, req: &SipRequest) -> Result<SipResponse, GenerateError> {
        generate_response(
            req,
            503,
            "Service Unavailable",
            &GenerateResponseOpts {
                to_tag: Some(self.tagger.for_request(req)),
                extra_headers: self.advertisement.get().cloned().unwrap_or_default(),
                ..Default::default()
            },
        )
    }
}

impl Refusals {
    /// Refusals remembering at most `memo_capacity` refused INVITEs. The
    /// To-tag secret is drawn from `id_gen` once, here.
    pub fn new(memo_capacity: usize, id_gen: &IdGen) -> Self {
        let render = Arc::new(Render {
            tagger: StatelessTagger::from_id_gen(id_gen),
            advertisement: OnceLock::new(),
        });
        let stateless = render.clone();
        let memo = InviteRefusals::with_capacity(
            Arc::new(move |req: &SipRequest| stateless.answer(req)),
            memo_capacity,
        );
        Self { render, memo, gate_refusing: Arc::new(AtomicBool::new(false)) }
    }

    /// The switch on new calls: set by the event-queue gate, its one writer,
    /// while it refuses (ADR-0050 §9), and read by the arrival brake and the
    /// transaction layer as each new INVITE arrives.
    pub fn gate_refusing(&self) -> &Arc<AtomicBool> {
        &self.gate_refusing
    }

    /// The memo and stateless answer the arrival brake and the transaction
    /// layer share.
    pub fn memo(&self) -> &InviteRefusals {
        &self.memo
    }

    /// State the deployment's `advertisement` for a minted final on every
    /// 503 these refusals answer from now on. The first statement stands: the
    /// refusals serve one worker, whose deployment does not change.
    pub fn advertise(&self, advertisement: &CapabilitySet) {
        let _ = self.render.advertisement.set(
            advertisement
                .lines()
                .into_iter()
                .map(|(name, value)| SipHeader {
                    name: name.as_wire_str().to_string().into(),
                    value: value.into(),
                })
                .collect(),
        );
    }

    /// The answer to `req`, refused by any rung; none where `req` states lines
    /// no response can echo.
    pub fn answer(&self, req: &SipRequest) -> Result<SipResponse, GenerateError> {
        self.render.answer(req)
    }

    /// The answer to `req`, whose sender is to send less: [`answer`](Self::answer)
    /// outside a dialog, a 500 with a `Retry-After` in one (RFC 3261 §14.2).
    pub fn answer_later(&self, req: &SipRequest) -> Result<SipResponse, GenerateError> {
        if req.to().tag().is_none() {
            return self.answer(req);
        }
        let retry_after = ("Retry-After".to_string().into(), RETRY_AFTER_S.to_string().into());
        let opts = GenerateResponseOpts {
            extra_headers: vec![SipHeader { name: retry_after.0, value: retry_after.1 }],
            ..Default::default()
        };
        generate_response(req, 500, "Server Internal Error", &opts)
    }
}

/// How long a peer told to send less waits before it repeats a request of a dialog.
const RETRY_AFTER_S: u32 = 5;

#[cfg(test)]
mod tests {
    use super::*;
    use sip_message::{serialize, CustomParser, SipMessage, SipParser};

    fn invite(branch: &str) -> SipRequest {
        let raw = format!(
            "INVITE sip:bob@127.0.0.1:5060 SIP/2.0\r\n\
Via: SIP/2.0/UDP 10.0.0.1:5555;branch={branch}\r\n\
Max-Forwards: 70\r\n\
From: <sip:alice@caller.test>;tag=alice-tag\r\n\
To: <sip:bob@b2bua.test>\r\n\
Call-ID: {branch}@10.0.0.1\r\n\
CSeq: 1 INVITE\r\n\
Contact: <sip:alice@10.0.0.1:5555>\r\n\
Content-Length: 0\r\n\r\n"
        );
        match CustomParser::new().parse(raw.as_bytes()).expect("fixture parses") {
            SipMessage::Request(r) => r,
            SipMessage::Response(_) => panic!("expected a request"),
        }
    }

    fn wire(resp: Result<SipResponse, GenerateError>) -> String {
        let resp = resp.expect("a refusal");
        String::from_utf8(serialize(&SipMessage::Response(resp))).expect("utf-8")
    }

    /// The bare 503 echoing the request: a To-tag, no `Retry-After`, no
    /// `Reason` (ADR-0037 item 3).
    #[test]
    fn the_refusal_is_the_bare_tagged_503() {
        let r = Refusals::new(16, &IdGen::seeded(1));
        let out = wire(r.answer(&invite("z9hG4bK-a")));
        assert!(out.starts_with("SIP/2.0 503 Service Unavailable\r\n"), "{out}");
        assert!(out.contains("Via: SIP/2.0/UDP 10.0.0.1:5555;branch=z9hG4bK-a\r\n"), "{out}");
        assert!(out.contains("Call-ID: z9hG4bK-a@10.0.0.1\r\n"), "{out}");
        assert!(out.contains("CSeq: 1 INVITE\r\n"), "{out}");
        assert!(!out.contains("Retry-After:"), "{out}");
        assert!(!out.contains("Reason:"), "{out}");
        let to = out.lines().find(|l| l.starts_with("To:")).expect("a To line");
        assert!(to.contains(";tag="), "{to}");
    }

    /// Every copy of one INVITE draws a byte-identical answer, from the memo
    /// and from a rung alike; distinct calls get distinct tags.
    #[test]
    fn every_copy_of_one_invite_draws_the_same_refusal() {
        let r = Refusals::new(16, &IdGen::seeded(1));
        let first = wire(r.memo().answer(&invite("z9hG4bK-a")));
        assert_eq!(first, wire(r.clone().memo().answer(&invite("z9hG4bK-a"))));
        assert_eq!(first, wire(r.answer(&invite("z9hG4bK-a"))));
        assert_ne!(first, wire(r.memo().answer(&invite("z9hG4bK-b"))));
    }

    /// A refusal is a final minted in the worker's own name: once the core
    /// states the deployment's advertisement, every 503 carries it.
    #[test]
    fn a_refusal_carries_the_advertisement_the_core_stated() {
        use sip_message::header::AcceptRange;
        let r = Refusals::new(16, &IdGen::seeded(1));
        let before = wire(r.answer(&invite("z9hG4bK-adv0")));
        assert!(!before.contains("Accept:"), "silent until stated: {before}");
        r.advertise(&CapabilitySet::stating(
            None,
            None,
            Some(vec![AcceptRange::new("application/sdp")]),
        ));
        let after = wire(r.answer(&invite("z9hG4bK-adv1")));
        assert!(after.contains("Accept: application/sdp\r\n"), "{after}");
    }
}
