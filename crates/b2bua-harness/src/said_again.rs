//! What a restarted worker says again: a message its previous incarnation
//! already sent, sent once more as the calls are taken back (`docs/guide/ha.md`,
//! R1, exceptions 3 and 4). [`SaidAgain`] keeps these copies off the wire, so a script
//! that counts what a party receives counts what one worker sends. The 2xx of an
//! INVITE and a reliable provisional go through: each is repeated until its
//! ACK (RFC 3261 §13.3.1.4) or its PRACK (RFC 3262 §3).
//!
//! An INVITE that drew a provisional is sent again as well, and a script does
//! not repeat its provisional: the copy stays off the wire, and the worker takes
//! that provisional again, as its peer's server transaction has it (§17.2.1).

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sip_message::parser::custom::CustomParser;
use sip_message::sniff::rseq_of;
use sip_message::{Method, SipMessage, SipParser, SipRequest};
use sip_net::UdpPacket;
use tokio::time::Instant;

/// The messages that left the worker's address, and whether the worker is
/// taking its calls back.
#[derive(Clone)]
pub(crate) struct SaidAgain {
    said: Arc<Mutex<Said>>,
    requests: bool,
}

#[derive(Default)]
struct Said {
    messages: HashSet<(SocketAddr, Vec<u8>)>,
    taking_back: bool,
    /// The INVITEs sent and still without a final, by their branch.
    dialled: HashMap<String, Dialled>,
    /// The provisionals the worker takes again.
    repeated: Vec<UdpPacket>,
}

#[derive(Default)]
struct Dialled {
    /// The INVITE as sent, and where.
    sent: Option<(SocketAddr, Vec<u8>)>,
    provisional: Option<UdpPacket>,
    cancelled: Option<Instant>,
}

impl SaidAgain {
    /// Holds back the copies of responses and ACKs, and with `requests` those of requests:
    /// a restart while none awaits its answer repeats none, so one is a defect.
    pub(crate) fn new(requests: bool) -> Self {
        Self { said: Arc::default(), requests }
    }

    /// From here to [`taken_back`](Self::taken_back) a message already sent
    /// stays off the wire. Nothing inbound is taken meanwhile, so no copy of a
    /// request draws one.
    pub(crate) fn taking_back(&self) {
        self.said.lock().expect("the messages sent").taking_back = true;
    }

    pub(crate) fn taken_back(&self) {
        self.said.lock().expect("the messages sent").taking_back = false;
    }

    /// Whether `datagram` to `dst` is such a copy; a message that is not is
    /// kept as sent.
    pub(crate) fn holds_back(&self, datagram: &[u8], dst: SocketAddr) -> bool {
        let Ok(message) = CustomParser::built().parse(datagram) else { return false };
        if let SipMessage::Request(request) = &message {
            if self.is_answered_for_the_peer(request, datagram, dst) {
                return true;
            }
        }
        if !self.is_sent_once(&message) || rseq_of(datagram).is_some() {
            return false;
        }
        let mut said = self.said.lock().expect("the messages sent");
        let new = said.messages.insert((dst, datagram.to_vec()));
        said.taking_back && !new
    }

    /// Whether `datagram` is a message [`new`](Self::new) names, other than one
    /// its sender repeats on a ladder of its own.
    fn is_sent_once(&self, message: &SipMessage) -> bool {
        match message {
            SipMessage::Response(r) => {
                !(r.cseq().method() == Method::Invite && (200..300).contains(&r.status()))
            }
            SipMessage::Request(r) => self.requests || r.method() == Method::Ack,
        }
    }

    /// Whether `request`, `datagram` to `dst`, is a copy, byte for byte, of an
    /// INVITE whose provisional the worker takes again in its place.
    fn is_answered_for_the_peer(
        &self,
        request: &SipRequest,
        datagram: &[u8],
        dst: SocketAddr,
    ) -> bool {
        let mut said = self.said.lock().expect("the messages sent");
        let said = &mut *said;
        let Some(branch) = request.top_via().branch().map(str::to_string) else { return false };
        match request.method() {
            Method::Invite => {
                let dialled = said.dialled.entry(branch).or_default();
                let this = Some((dst, datagram.to_vec()));
                let Some(provisional) = &dialled.provisional else {
                    dialled.sent = this;
                    return false;
                };
                if dialled.sent != this {
                    return false;
                }
                if said.taking_back {
                    said.repeated.push(provisional.clone());
                }
                said.taking_back
            }
            Method::Cancel => {
                if let Some(dialled) = said.dialled.get_mut(&branch) {
                    dialled.cancelled.get_or_insert_with(Instant::now);
                }
                false
            }
            _ => false,
        }
    }

    /// Notes what `packet`, just taken, answers.
    pub(crate) fn taken(&self, packet: &UdpPacket) {
        let Ok(SipMessage::Response(r)) = CustomParser::built().parse(&packet.raw) else { return };
        let Some(branch) = r.top_via().branch() else { return };
        if r.cseq().method() != Method::Invite {
            return;
        }
        let mut said = self.said.lock().expect("the messages sent");
        if r.status() >= 200 {
            said.dialled.remove(branch);
        } else if let Some(dialled) = said.dialled.get_mut(branch) {
            dialled.provisional = Some(packet.clone());
        }
    }

    /// The next provisional the worker takes again.
    pub(crate) fn repeated(&self) -> Option<UdpPacket> {
        self.said.lock().expect("the messages sent").repeated.pop()
    }

    /// Whether an INVITE it cancelled still waits for its final, 64·T1 at most (RFC 3261 §9.1).
    pub(crate) fn awaits_a_cancelled_final(&self) -> bool {
        self.said
            .lock()
            .expect("the messages sent")
            .dialled
            .values()
            .any(|d| d.cancelled.is_some_and(|at| at.elapsed() < Duration::from_secs(32)))
    }
}
