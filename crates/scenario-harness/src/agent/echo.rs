//! An echo peer ([`Harness::echo_party`](super::Harness::echo_party)): a
//! party whose endpoint answers each reaction to its message with that
//! message again. It sends its final to an INVITE again on every ACK of it,
//! and a request again on every final to it, each echo after the party's pace,
//! through the party's recorded endpoint. A compliant answerer answers a
//! peer's copies of one message up to the ladder's re-sends at any pace and
//! past them at most one per T1 within 64·T1 (RFC 3261 §13.3.1.4, §17.2.1,
//! §17.2.2), so the echoes of one message stay under [`ECHO_CAP`]: reaching it
//! is an overrun, the answerer looping with the peer. A request a 481 answered
//! is never echoed: its answerer holds nothing the request names (§12.2.2) and
//! may answer each copy as a stateless UAS does (§8.2.7), one answer per copy.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use sip_message::sniff::{identity, Identity};
use sip_net::{
    RecvTap, SendError, SendTap, SocketBuffers, UdpEndpoint, UdpEndpointCounters, UdpPacket,
};

/// The echoes of one message, at most: above the 2xx ladder's 10 re-sends
/// plus one copy per T1 over 64·T1 at the slowest pace (about 64).
pub const ECHO_CAP: u32 = 80;

/// How long an echo peer waits before each echo: at once, or just past T1,
/// where a compliant answerer answers every copy until 64·T1.
pub const ECHO_PACES: [Duration; 2] = [Duration::ZERO, Duration::from_millis(600)];

/// The final of a request naming no dialog or transaction its answerer holds
/// (RFC 3261 §12.2.2): no echo.
const NAMES_NOTHING: u16 = 481;

/// What an echo party's run came to: the echoes it sent, and the message
/// whose echoes reached [`ECHO_CAP`], if one did.
#[derive(Debug, Default)]
pub struct EchoTally {
    pub echoes: u32,
    pub overrun: Option<String>,
}

/// What an echoed message is keyed by: a final to an INVITE by its Call-ID,
/// To tag and CSeq, which its ACK names (§17.1.1.3, §13.2.2.4); a request by
/// its transaction, its top Via branch and method (§17.2.3).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Key {
    Final { call_id: String, to_tag: String, cseq: u32 },
    Request { branch: String, method: String },
}

fn final_key(id: &Identity<'_>) -> Option<Key> {
    Some(Key::Final {
        call_id: id.call_id?.to_string(),
        to_tag: id.to_tag.unwrap_or_default().to_string(),
        cseq: id.cseq?,
    })
}

#[derive(Default)]
struct Echoes {
    sent: HashMap<Key, (Vec<u8>, SocketAddr)>,
    drawn: HashMap<Key, u32>,
    tally: EchoTally,
}

impl Echoes {
    /// Keep `raw`, sent to `dst`, when a reaction to it is echoed.
    fn on_outbound(&mut self, raw: &[u8], dst: SocketAddr) {
        let id = identity(raw);
        let key = match (id.status, id.method) {
            (Some(status), _) if status >= 200 && id.cseq_method == Some("INVITE") => {
                final_key(&id)
            }
            (None, Some(method)) if method != "ACK" => id
                .branch
                .map(|b| Key::Request { branch: b.to_string(), method: method.to_string() }),
            _ => None,
        };
        if let Some(key) = key {
            self.sent.insert(key, (raw.to_vec(), dst));
        }
    }

    /// The echo the inbound `raw` draws: an ACK of our final, or a final to
    /// our request. The first past [`ECHO_CAP`] is noted as the overrun.
    fn on_inbound(&mut self, raw: &[u8]) -> Option<(Vec<u8>, SocketAddr)> {
        let id = identity(raw);
        let key = match (id.method, id.status) {
            (Some("ACK"), _) => final_key(&id)?,
            (None, Some(NAMES_NOTHING)) => return None,
            (None, Some(status)) if status >= 200 => {
                Key::Request { branch: id.branch?.to_string(), method: id.cseq_method?.to_string() }
            }
            _ => return None,
        };
        let sent = self.sent.get(&key)?.clone();
        let drawn = self.drawn.entry(key).or_default();
        *drawn += 1;
        if *drawn > ECHO_CAP {
            if self.tally.overrun.is_none() {
                self.tally.overrun = Some(sip_message::sniff::first_line(&sent.0));
            }
            return None;
        }
        self.tally.echoes += 1;
        Some(sent)
    }
}

/// The endpoint of an echo party: `inner`, the party's recorded endpoint,
/// with the echoes its reactions draw.
pub(crate) struct EchoEndpoint {
    inner: Arc<dyn UdpEndpoint>,
    pace: Duration,
    echoes: Arc<Mutex<Echoes>>,
    /// Set when the run ends: an echo still waiting out its pace is not sent.
    ended: Arc<AtomicBool>,
}

/// The handle a harness keeps on one echo party.
#[derive(Clone)]
pub(crate) struct EchoHandle {
    echoes: Arc<Mutex<Echoes>>,
    ended: Arc<AtomicBool>,
}

impl EchoHandle {
    /// End the echoes, and take what the party's run came to.
    pub(crate) fn end(&self) -> EchoTally {
        self.ended.store(true, Ordering::Relaxed);
        std::mem::take(&mut self.echoes.lock().expect("echoes").tally)
    }
}

impl EchoEndpoint {
    pub(crate) fn wrap(inner: Arc<dyn UdpEndpoint>, pace: Duration) -> (Self, EchoHandle) {
        let echoes = Arc::new(Mutex::new(Echoes::default()));
        let ended = Arc::new(AtomicBool::new(false));
        let handle = EchoHandle { echoes: echoes.clone(), ended: ended.clone() };
        (Self { inner, pace, echoes, ended }, handle)
    }

    fn react(&self, packet: &Option<UdpPacket>) {
        let Some(packet) = packet else { return };
        let Some((raw, dst)) = self.echoes.lock().expect("echoes").on_inbound(&packet.raw) else {
            return;
        };
        let (inner, pace, ended) = (self.inner.clone(), self.pace, self.ended.clone());
        tokio::spawn(async move {
            tokio::time::sleep(pace).await;
            if !ended.load(Ordering::Relaxed) {
                let _ = inner.send_to(&raw, dst).await;
            }
        });
    }
}

#[async_trait]
impl UdpEndpoint for EchoEndpoint {
    async fn send_to(&self, buf: &[u8], dst: SocketAddr) -> Result<(), SendError> {
        self.echoes.lock().expect("echoes").on_outbound(buf, dst);
        self.inner.send_to(buf, dst).await
    }
    async fn recv(&self) -> Option<UdpPacket> {
        let packet = self.inner.recv().await;
        self.react(&packet);
        packet
    }
    fn try_recv(&self) -> Option<UdpPacket> {
        let packet = self.inner.try_recv();
        self.react(&packet);
        packet
    }
    fn peek_queued(&self) -> Vec<UdpPacket> {
        self.inner.peek_queued()
    }
    fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr()
    }
    fn egress_local_addr(&self, dst: SocketAddr) -> SocketAddr {
        self.inner.egress_local_addr(dst)
    }
    fn queue_depth(&self) -> usize {
        self.inner.queue_depth()
    }
    fn queue_wait(&self) -> Duration {
        self.inner.queue_wait()
    }
    fn queue_max(&self) -> usize {
        self.inner.queue_max()
    }
    fn counters(&self) -> UdpEndpointCounters {
        self.inner.counters()
    }
    fn socket_buffers(&self) -> Option<SocketBuffers> {
        self.inner.socket_buffers()
    }
    fn install_recv_tap(&self, tap: RecvTap) -> bool {
        self.inner.install_recv_tap(tap)
    }
    fn install_send_tap(&self, tap: SendTap) -> bool {
        self.inner.install_send_tap(tap)
    }
}

#[cfg(test)]
mod tests;
