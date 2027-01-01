//! One turn of the owner loop: what it takes, behind a panic boundary (ADR-0051 §5).
//! A turn cut short costs the transaction it is for, which [`clear`](super::cut_turn)
//! settles, and is counted. A second panic while it settles is counted and leaves
//! that transaction to its lifetime. The caller of a command cut short reads the
//! layer as closed, but for a request it sends: that one is told as unanswered.

use std::any::Any;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::{pin, Pin};
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use futures_util::FutureExt;
use sip_message::{Bytes, Method, SipMessage, SipRequest};
use sip_net::UdpPacket;

use super::cut_turn::Took;
use super::handle::{Command, Forget};
use super::home::{HomeId, Homes};
use super::owner::Owner;
use super::refusals::HeldInvite;
use super::stream_gate::OnStream;
use super::txn::Timer;
use super::unreached::Unreached;

/// What a panic unwound with.
pub(super) type Panic = Box<dyn Any + Send>;

/// What one turn of the loop took.
pub(super) enum Work {
    Forget(Forget),
    Unreached(Unreached),
    Command(Command),
    Timer(Timer),
    Sweep,
    Packet(UdpPacket, HomeId),
}

/// What a turn did so far, read where it is cut short.
#[derive(Default)]
pub(super) struct Done {
    /// It opened a server transaction.
    pub(super) opened: bool,
    /// The consumer was handed an event, now or in the backlog.
    pub(super) handed_up: bool,
    /// A client transaction took its final.
    pub(super) finished: bool,
    /// The identity held for the transaction about to open.
    pub(super) held: Option<HeldInvite>,
}

/// How a turn ended.
pub(super) enum Turn {
    /// It served this message.
    Served(Bytes),
    /// It did something else.
    Taken,
    /// It unwound, on what is of `call` where one reads.
    Cut { panic: Panic, call: Option<String> },
}

impl Owner {
    /// Take `work`, whole or cut short, its transaction settled.
    pub(super) async fn turn(&mut self, homes: &Homes, work: Work) -> Turn {
        self.done = Done::default();
        let cut = match work {
            Work::Packet(mut packet, home) => {
                let (raw, src) = (packet.raw.clone(), packet.src);
                self.know_sender(&mut packet, home);
                let handled = bounded(pin!(self.handle_packet(homes, packet, home))).await;
                match handled {
                    Ok(()) => return self.over(Turn::Served(raw)),
                    Err(panic) => Err((panic, Took::Packet(raw, (src, home)))),
                }
            }
            Work::Timer(timer) => {
                let fired = bounded(pin!(self.fire_timer(homes, &timer))).await;
                fired.map_err(|panic| (panic, Took::Timer(timer)))
            }
            Work::Command(Command::SendRequest { msg, dest, home, txn_type, reply }) => {
                let (image, hop) = (msg.image().clone(), dest.clone());
                match bounded(pin!(self.do_send_request((homes, home), *msg, dest, txn_type))).await
                {
                    Ok(handle) => {
                        let _ = reply.send(handle);
                        Ok(())
                    }
                    Err(panic) => Err((panic, Took::Send { image, hop, kind: txn_type, reply })),
                }
            }
            Work::Command(command) => {
                let took = Took::of(&command);
                let run = bounded(pin!(self.handle_command(homes, command))).await;
                run.map_err(|panic| (panic, took))
            }
            Work::Forget(f) => {
                let forget = async { self.forget_unanswered(&f.key, &f.call_id, &f.from_tag) };
                bounded(pin!(forget))
                    .await
                    .map_err(|panic| (panic, Took::Call(None, Some(f.call_id))))
            }
            Work::Unreached(Unreached(message)) => {
                let took = Took::Message(message.clone());
                let end = async { self.end_unreached(Unreached(message)) };
                bounded(pin!(end)).await.map_err(|panic| (panic, took))
            }
            Work::Sweep => bounded(pin!(async { self.sweep() }))
                .await
                .map_err(|panic| (panic, Took::Call(None, None))),
        };
        match cut {
            Ok(()) => self.over(Turn::Taken),
            Err((panic, took)) => {
                let call = self.call_of(&took);
                self.count_cut(call.as_deref());
                if bounded(pin!(Box::pin(self.clear(homes, took)))).await.is_err() {
                    self.count_cut(call.as_deref());
                }
                self.over(Turn::Cut { panic, call })
            }
        }
    }

    /// `turn`, ended: nothing of its message is left for the next, and a backlog
    /// is offered again.
    fn over(&mut self, turn: Turn) -> Turn {
        self.on_stream = None;
        self.sender = None;
        self.zone = None;
        self.is_told_unreached = false;
        if self.has_backlog() {
            self.arm_event_retry();
        }
        turn
    }

    /// What the turn owes once it is over: the sends of the transactions that left,
    /// then the `CallQuiesced` notices, behind its own events, so the router
    /// never releases a takeover copy ahead of the ACK or the `Timeout` that
    /// cleared its call's last transaction (ADR-0014). One that panics is
    /// lost alone, counted: ask again for the rest.
    pub(super) async fn end_turn(&mut self, homes: &Homes) -> Result<(), Panic> {
        let owed = async {
            self.flush_owed_sends(homes).await;
            self.flush_pending_quiesce();
        };
        let ended = bounded(pin!(owed)).await;
        if ended.is_err() {
            self.count_cut(None);
        }
        ended
    }

    /// Take from `packet` who sent it, for the length of this turn.
    fn know_sender(&mut self, packet: &mut UdpPacket, home: HomeId) {
        let place = std::mem::take(&mut packet.queued);
        let behind = Duration::from_millis(packet.behind_ms.into());
        let carried = OnStream { connection: packet.connection, behind, place };
        self.on_stream = self.is_reliable(home).then_some(carried);
        self.sender = packet.peer.take();
        self.zone = packet.zone.take();
        self.is_told_unreached = packet.unreached;
    }

    /// The Call-ID `raw` is of, where it shows a call served: not a peer's
    /// supervision, an out-of-dialog OPTIONS, nor what does not read.
    pub(super) fn call_served(&self, raw: &Bytes) -> Option<String> {
        let supervises =
            |req: &SipRequest| req.method() == Method::Options && req.to().tag().is_none();
        match self.read(raw)? {
            SipMessage::Request(req) if supervises(&req) => None,
            message => Some(call_id_of(&message)),
        }
    }

    /// The Call-ID of the message `raw`; `None` where none reads.
    pub(super) fn call_id_in(&self, raw: &Bytes) -> Option<String> {
        self.read(raw).as_ref().map(call_id_of)
    }

    fn count_cut(&self, call: Option<&str>) {
        self.metrics.turn_panics.fetch_add(1, Relaxed);
        tracing::error!(call, "a turn of the transaction layer panicked; it is cut short");
    }
}

fn call_id_of(message: &SipMessage) -> String {
    match message {
        SipMessage::Request(req) => req.call_id().as_str().to_string(),
        SipMessage::Response(resp) => resp.call_id().as_str().to_string(),
    }
}

/// `turn`, or what it unwound with. Whatever it left half done is settled by
/// [`Owner::clear`], and by the lifetime of its transaction.
async fn bounded<T>(turn: Pin<&mut impl Future<Output = T>>) -> Result<T, Panic> {
    AssertUnwindSafe(turn).catch_unwind().await
}
