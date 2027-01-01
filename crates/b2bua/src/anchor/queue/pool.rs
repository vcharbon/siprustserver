//! The queue's dispatcher: up to `in_flight` sends at once, one per name,
//! each a task of its own, under a supervisor ([`supervised`]).

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;

use tokio::task::{Id, JoinError, JoinSet};
use tokio::time::Instant;

use super::line::{Next, State};
use super::{unanswered, CommandQueue, GoneSource};
use crate::anchor::{AnchorCommand, Answer, Release, SessionEnd, SessionReport, Unreachable};
use shared_loop::AbortOnDrop;

/// What a send task ends with.
type Sent = Result<Answer, Unreachable>;

/// The name and ticket of each send task in flight.
type InFlight = HashMap<Id, (Arc<str>, u64)>;

impl CommandQueue {
    /// The dispatcher, until the task is aborted with the worker. A
    /// dispatcher that panics is logged, counted and started again; every
    /// send it had in flight is aborted and counts as a failed send.
    pub(crate) async fn run(self: Arc<Self>) {
        let queue = self.clone();
        supervised(move || queue.clone().dispatch(), || self.recover()).await;
    }

    /// The dispatcher panicked at `now`: its sends in flight failed, and
    /// the queue backs off, once; a flush waiting for those sends is woken
    /// once nothing is left. A release those failures give up is recorded.
    pub(super) fn recover(&self) {
        let now = Instant::now();
        let mut state = self.lock();
        let in_flight = state.fail_in_flight(now, self.bounds.retry);
        if !state.backing_off(now) {
            state.back_off(now);
        }
        state.counts.restarts += 1;
        self.settled_if_empty(&state);
        let given_up = state.take_given_up();
        drop(state);
        self.ended.notify_waiters();
        self.record_given_up(given_up);
        tracing::error!(in_flight, "relay command dispatcher panicked; restarting it");
    }

    /// Start every send due, then wait for a send to end, a command to be
    /// handed over or the next due instant.
    pub(super) async fn dispatch(self: Arc<Self>) {
        let mut sends: JoinSet<Sent> = JoinSet::new();
        let mut names = InFlight::new();
        loop {
            #[cfg(test)]
            self.panic_when_asked();
            let due = self.start_due(&mut sends, &mut names);
            tokio::select! {
                Some(joined) = sends.join_next_with_id(), if !sends.is_empty() => {
                    self.joined(joined, &mut names);
                }
                () = self.wake.notified() => {}
                () = until(due) => {}
            }
        }
    }

    /// Start every send due now within the pool's bound; the instant the
    /// next one is due, if no send ends first.
    fn start_due(&self, sends: &mut JoinSet<Sent>, names: &mut InFlight) -> Option<Instant> {
        for _ in 0..self.bounds.in_flight {
            let next = self.lock().next(Instant::now(), self.bounds.in_flight);
            let taken = match next {
                Next::Send(taken) => taken,
                Next::Wait(due) => return due,
            };
            let task = sends.spawn(observe::keep_node(self.send(taken.command)));
            names.insert(task.id(), (taken.name, taken.ticket));
        }
        None
    }

    /// `command`'s send, failed past the send bound.
    fn send(&self, command: AnchorCommand) -> impl Future<Output = Sent> + Send + 'static {
        let (port, bound) = (self.port.clone(), self.bounds.send);
        async move {
            let answer = tokio::time::timeout(bound, port.send(&command)).await;
            answer.unwrap_or_else(|_| Err(unanswered()))
        }
    }

    /// Settle the send task that ended: answered, what the answer says of a
    /// statement or a release read, or failed, a panic counted. A release
    /// answered, or given up by the failure, is recorded; one an exit gave
    /// up while it ran was recorded then.
    fn joined(&self, joined: Result<(Id, Sent), JoinError>, names: &mut InFlight) {
        let now = Instant::now();
        let (id, answer, panicked) = match joined {
            Ok((id, sent)) => (id, sent.ok(), false),
            Err(error) => (error.id(), None, error.is_panic()),
        };
        let Some((name, ticket)) = names.remove(&id) else { return };
        let mut state = self.lock();
        let read = match answer {
            Some(answer) => match state.answered(&name, ticket, now) {
                Some((command, abandoned)) => read(&mut state, &command, &answer, abandoned),
                None => Read::default(),
            },
            None => {
                state.failed(&name, ticket, now, self.bounds.retry);
                Read::default()
            }
        };
        if panicked {
            state.counts.restarts += 1;
        }
        self.settled_if_empty(&state);
        let given_up = state.take_given_up();
        drop(state);
        self.ended.notify_waiters();
        if read.gone {
            self.post_gone(&name, GoneSource::NotHeld);
        }
        if let Some((release, end, report)) = read.released {
            self.record(&release, end, report);
        }
        self.record_given_up(given_up);
        if panicked {
            tracing::error!("a relay command send panicked; it counts as a failed send");
        }
    }
}

/// What an answer says of the command it settled.
#[derive(Default)]
struct Read {
    /// A far address whose session the relay does not hold.
    gone: bool,
    /// A release, and how it ended.
    released: Option<(Release, SessionEnd, SessionReport)>,
}

/// What `answer` says of `command`, read into `state`: a statement refused
/// is counted, and a release by how it ended, unless an exit gave it up
/// while it ran (`abandoned`).
fn read(state: &mut State, command: &AnchorCommand, answer: &Answer, abandoned: bool) -> Read {
    match (command, answer) {
        (AnchorCommand::Release(_), _) if abandoned => Read::default(),
        (AnchorCommand::Release(release), answer) => {
            let (end, report) = released(state, answer);
            Read { gone: false, released: Some((release.clone(), end, report)) }
        }
        (AnchorCommand::Far(_), Answer::NotHeld) => Read { gone: true, released: None },
        (_, Answer::Refused(_)) => {
            state.counts.statements_refused += 1;
            Read::default()
        }
        _ => Read::default(),
    }
}

/// How a release the relay answered `answer` ended, and what it reported,
/// counted into `state`. A release answered taken is one released with no
/// report.
fn released(state: &mut State, answer: &Answer) -> (SessionEnd, SessionReport) {
    let counts = &mut state.counts;
    let none = SessionReport::default();
    let (end, report, count) = match answer {
        Answer::Released(report) if *report == none => {
            (SessionEnd::Unreported, none, &mut counts.releases_unreported)
        }
        Answer::Released(report) => (SessionEnd::Released, *report, &mut counts.releases_reported),
        Answer::Taken => (SessionEnd::Unreported, none, &mut counts.releases_unreported),
        Answer::NotHeld => (SessionEnd::NotHeld, none, &mut counts.releases_not_held),
        Answer::Refused(_) => (SessionEnd::Refused, none, &mut counts.releases_refused),
    };
    *count += 1;
    (end, report)
}

/// Resolves at `due`, or never when `None`.
async fn until(due: Option<Instant>) {
    match due {
        Some(due) => tokio::time::sleep_until(due).await,
        None => std::future::pending().await,
    }
}

/// Run the task `body` makes until it ends, taken up by any free thread; each
/// time it panics, `recover` runs and `body` makes it again. The task dies with
/// the supervisor.
pub(crate) async fn supervised<F, Fut>(mut body: F, mut recover: impl FnMut())
where
    F: FnMut() -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    loop {
        let mut task = AbortOnDrop(observe::spawn_keeping_node(shared_loop::run(body())));
        match (&mut task.0).await {
            Err(error) if error.is_panic() => recover(),
            _ => return,
        }
    }
}
