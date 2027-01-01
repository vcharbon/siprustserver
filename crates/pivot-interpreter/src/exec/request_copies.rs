//! The copies a party of an authored document sends of its own request over UDP while no
//! final answers it (RFC 3261 §17.1.2.2), and the responses those copies draw again.
//!
//! They are the run's own: recorded as repeats of the step that sent the request, counted on
//! no ladder (§6.9), holding neither the flow nor the settle; the verdict states them
//! ([`RequestCopies`]) and turns on none. A document come from a capture states its copies,
//! and no other goes.

use pivot_schema::bundle::{Dir, Failure, RequestCopies};
use pivot_schema::case::Origin;
use scenario_harness::Agent;
use sip_message::{Method, SipMessage, SipRequest, SipResponse};
use sip_retransmit::timers::{ms, T1};
use sip_retransmit::{Class, Ladder};
use tokio::time::Instant;

use super::Runner;
use crate::plan::CompiledStep;

/// The recording note of a response drawn again by one of the run's own copies.
const DRAWN: &str = "the response again, drawn by a copy this run sent of its request";

/// A request an authored step sent over UDP.
pub(super) struct SentRequest {
    step: String,
    leg: String,
    agent: Agent,
    wire: Vec<u8>,
    dst: std::net::SocketAddr,
    branch: String,
    method: Method,
    /// Timer E and when it fires next; `None` past the final or Timer F.
    timer_e: Option<(Ladder, Instant)>,
    /// The copies sent.
    copies: u32,
    /// The responses come again that a copy drew.
    drawn: u32,
    /// Until when a copy may still draw one: T1 past the first final, after which no copy
    /// leaves. `None` before that final.
    draws_until: Option<Instant>,
    /// The distinct responses taken.
    answers: Vec<Vec<u8>>,
}

impl SentRequest {
    /// Whether `response` answers this request (§17.1.3).
    fn answered_by(&self, response: &SipResponse) -> bool {
        response.top_via().branch() == Some(self.branch.as_str())
            && *response.cseq().method() == self.method
    }

    /// Take its response `bytes` of `status`: whether it is one already taken, that a copy
    /// drew again.
    fn take(&mut self, status: u16, bytes: &[u8]) -> bool {
        match &mut self.timer_e {
            Some((ladder, _)) if status < 200 => ladder.retarget(Class::NonInviteProceeding),
            timer_e => *timer_e = None,
        }
        let now = Instant::now();
        if status >= 200 {
            self.draws_until.get_or_insert(now + ms(T1));
        }
        if !self.answers.iter().any(|taken| taken == bytes) {
            self.answers.push(bytes.to_vec());
            return false;
        }
        let drawn = self.drawn < self.copies && self.draws_until.is_none_or(|until| now <= until);
        self.drawn += u32::from(drawn);
        drawn
    }
}

impl<'a, 'p> Runner<'a, 'p> {
    /// Keep the non-INVITE `request` that `step` sent as `wire`, to send it again on Timer E:
    /// an authored step that states no count of its copies, on a leg that carries them.
    pub(super) fn copy_until_answered(
        &mut self,
        step: &CompiledStep,
        request: &SipRequest,
        agent: &Agent,
        wire: &[u8],
        dst: std::net::SocketAddr,
    ) {
        let authored = self.instance.plan().document().case.origin == Origin::Authored;
        if !authored || step.retransmits.is_some() {
            return;
        }
        let Ok(schedule) = self.repeats.schedule_on(&step.leg, wire, &[]) else { return };
        if !matches!(schedule.class(), Some(Class::NonInviteClient | Class::CancelClient)) {
            return;
        }
        let Some(branch) = request.top_via().branch() else { return };
        let armed = Ladder::armed(schedule);
        self.sent_requests.push(SentRequest {
            step: step.id.clone(),
            leg: step.leg.clone(),
            agent: agent.clone(),
            wire: wire.to_vec(),
            dst,
            branch: branch.to_string(),
            method: request.method().clone(),
            timer_e: armed.map(|(ladder, wait)| (ladder, Instant::now() + wait)),
            copies: 0,
            drawn: 0,
            draws_until: None,
            answers: Vec::new(),
        });
    }

    /// `wake`, or the soonest copy due before it. A run with nothing else to wait for waits
    /// for no copy.
    pub(super) fn or_copy_due(&self, wake: Instant) -> Instant {
        let due = self.sent_requests.iter().filter_map(|sent| sent.timer_e.as_ref());
        due.map(|(_, at)| *at).fold(wake, Instant::min)
    }

    /// Send every copy now due. `false` once a send fails.
    pub(super) async fn send_due_copies(&mut self) -> bool {
        let now = Instant::now();
        for i in 0..self.sent_requests.len() {
            let sent = &mut self.sent_requests[i];
            let Some((mut ladder, at)) = sent.timer_e.take_if(|(_, at)| *at <= now) else {
                continue;
            };
            let n = ladder.rung();
            sent.timer_e = ladder.advance().map(|wait| (ladder, at + wait));
            sent.copies += 1;
            let (step, leg, wire) = (sent.step.clone(), sent.leg.clone(), sent.wire.clone());
            if let Err(e) = sent.agent.try_send_datagram(&wire, sent.dst).await {
                let detail = format!("copy {n} of a request no final answers: {e}");
                self.instance.fail(Failure::SendFailed { step, leg, detail });
                return false;
            }
            let note = format!("copy {n}, this run's own: no final answers the request yet");
            self.instance.recording().push_repeat(
                &leg,
                Dir::Out,
                self.now_us(),
                wire,
                Some(&step),
                Some(&note),
            );
        }
        true
    }

    /// Take `message`, arrived as `bytes`, for the request it answers, whose copies its final
    /// ends. Whether it is a response one of those copies drew again: recorded here, it is no
    /// arrival of the flow's nor of the settle's.
    pub(super) fn drawn_again(&mut self, message: &SipMessage, bytes: &[u8]) -> bool {
        let SipMessage::Response(response) = message else { return false };
        let answered = self.sent_requests.iter_mut().find(|sent| sent.answered_by(response));
        let Some(sent) = answered else { return false };
        if !sent.take(response.status(), bytes) {
            return false;
        }
        let leg = sent.leg.clone();
        self.instance.recording().push_repeat(
            &leg,
            Dir::In,
            self.now_us(),
            bytes.to_vec(),
            None,
            Some(DRAWN),
        );
        true
    }

    /// State in the verdict each request that went again and how often.
    pub(super) fn state_request_copies(&mut self) {
        let copied = self.sent_requests.iter().filter(|sent| sent.copies > 0);
        let notes = copied.map(|sent| RequestCopies {
            step: sent.step.clone(),
            leg: sent.leg.clone(),
            copies: sent.copies,
        });
        self.instance.note_request_copies(notes.collect());
    }
}
