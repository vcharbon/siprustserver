//! The state of a worker's relay command queue ([`State`]): what each session
//! name has queued and in flight, and two indices over the names. `ages`
//! holds every name with a command queued, by its oldest queued command's
//! hand-over; `ready` holds the names that may send now (a command queued,
//! none in flight), by that hand-over or the end of the name's own backoff,
//! whichever is later. Every change of a name goes through [`State::edit`],
//! which restates the name's keys in both indices and the count of queued
//! commands before it returns, and forgets a name left with nothing.

use std::collections::{BTreeMap, HashMap};
use std::ops::Bound;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use super::{OpeningRefused, RelayBacklog, RelayCounts};
use crate::anchor::relay::RelayBounds;
use crate::anchor::{AnchorCommand, AnchorSideId, Far, FarSecurity, Release, Unaddressed};

/// The wait before the first send after a failed send.
pub(super) const BACKOFF_INITIAL: Duration = Duration::from_millis(200);

/// The longest wait between two sends while the relay keeps failing.
pub(crate) const BACKOFF_MAX: Duration = Duration::from_secs(5);

/// A key of an index: an instant, and the name's own number, which keeps
/// two names' keys apart.
type Key = (Instant, u64);

/// What one side of a name last stated and has not sent.
enum Statement {
    Far(Far),
    Unaddressed,
}

/// The command a name has in flight: when it was handed over, when its send
/// started, the number its settle must name, and whether an exit gave it up
/// while it ran.
struct Sending {
    command: AnchorCommand,
    at: Instant,
    started: Instant,
    ticket: u64,
    abandoned: bool,
}

/// What one name has queued and in flight, each queued command with the
/// instant it was handed over.
struct Pending {
    seq: u64,
    caller: Option<(Statement, Instant)>,
    callee: Option<(Statement, Instant)>,
    release: Option<(Release, Instant)>,
    /// A release was handed over: it is queued or in flight, and no
    /// statement is queued after it.
    released: bool,
    /// Nothing of it is sent, and no statement whose send fails is queued
    /// again, until it is let go.
    held: bool,
    /// The side whose statement leaves first; `None`: the caller's.
    lead: Option<AnchorSideId>,
    sending: Option<Sending>,
    /// The name's own failed sends in a row, the first of them at
    /// `failing_since`, and no send of it before `cool_until`.
    failures: u32,
    failing_since: Option<Instant>,
    cool_until: Option<Instant>,
    age_key: Option<Key>,
    ready_key: Option<Key>,
}

/// An opening missed and still awaited for its late answer.
pub(super) struct Late {
    pub(super) name: Arc<str>,
    /// Whether a release of its session was handed over, since or before and
    /// not settled then.
    released: bool,
}

/// What a sweep or an exit gave up, by kind: the names whose release it gave
/// up, an exit's openings awaited for their late answer among them, and the
/// statements.
#[derive(Default)]
struct GivenUp {
    releases: Vec<Arc<str>>,
    statements: u64,
}

impl GivenUp {
    fn count(&mut self, name: &Arc<str>, command: &AnchorCommand) {
        match command {
            AnchorCommand::Release(_) => self.releases.push(name.clone()),
            AnchorCommand::Far(_) | AnchorCommand::Unaddressed(_) => self.statements += 1,
        }
    }

    /// The releases given up, the late openings among them.
    fn release_count(&self) -> u64 {
        u64::try_from(self.releases.len()).unwrap_or(u64::MAX)
    }
}

impl Pending {
    fn new(seq: u64) -> Self {
        Self {
            seq,
            caller: None,
            callee: None,
            release: None,
            released: false,
            held: false,
            lead: None,
            sending: None,
            failures: 0,
            failing_since: None,
            cool_until: None,
            age_key: None,
            ready_key: None,
        }
    }

    fn side(&mut self, side: AnchorSideId) -> &mut Option<(Statement, Instant)> {
        match side {
            AnchorSideId::Caller => &mut self.caller,
            AnchorSideId::Callee => &mut self.callee,
        }
    }

    fn stated(&self, side: AnchorSideId) -> bool {
        match side {
            AnchorSideId::Caller => self.caller.is_some(),
            AnchorSideId::Callee => self.callee.is_some(),
        }
    }

    fn queued(&self) -> usize {
        usize::from(self.caller.is_some())
            + usize::from(self.callee.is_some())
            + usize::from(self.release.is_some())
    }

    /// The hand-over of its oldest queued command.
    fn oldest(&self) -> Option<Instant> {
        let caller = self.caller.as_ref().map(|(_, at)| *at);
        let callee = self.callee.as_ref().map(|(_, at)| *at);
        let release = self.release.as_ref().map(|(_, at)| *at);
        [caller, callee, release].into_iter().flatten().min()
    }

    /// `command`, handed over at `at`: a statement takes its side's place,
    /// the newer of a far address and an unaddressed side standing; the
    /// first release drops the sides' statements; once released, the name
    /// takes nothing more.
    fn take(&mut self, command: AnchorCommand, at: Instant) {
        if self.released {
            return;
        }
        match command {
            AnchorCommand::Release(release) => {
                self.caller = None;
                self.callee = None;
                self.release = Some((release, at));
                self.released = true;
            }
            AnchorCommand::Far(far) => {
                let side = far.side;
                let secured = matches!(far.security, FarSecurity::Secured(_));
                if secured && !self.owes(side.other()) {
                    self.lead = Some(side);
                }
                *self.side(side) = Some((Statement::Far(far), at));
            }
            AnchorCommand::Unaddressed(unaddressed) => {
                *self.side(unaddressed.side) = Some((Statement::Unaddressed, at));
            }
        }
    }

    /// `release`, handed over at `at`, taken even where one is in flight, to
    /// leave after it; one queued stands.
    fn take_again(&mut self, release: AnchorCommand, at: Instant) {
        if self.release.is_none() {
            self.released = false;
        }
        self.take(release, at);
    }

    /// Whether a statement of `side` is queued or in flight.
    fn owes(&self, side: AnchorSideId) -> bool {
        let sending = self.sending.as_ref().map(|sending| &sending.command);
        let in_flight = match sending {
            Some(AnchorCommand::Far(far)) => far.side == side,
            Some(AnchorCommand::Unaddressed(unaddressed)) => unaddressed.side == side,
            Some(AnchorCommand::Release(_)) | None => false,
        };
        in_flight || self.stated(side)
    }

    /// Its next command, the statement of the side that leads, then the other
    /// side's, then the release, put in flight as `ticket`.
    fn send_next(&mut self, name: &str, now: Instant, ticket: u64) -> Option<AnchorCommand> {
        let (command, at) = self.next_command(name)?;
        let sending =
            Sending { command: command.clone(), at, started: now, ticket, abandoned: false };
        self.sending = Some(sending);
        Some(command)
    }

    fn next_command(&mut self, name: &str) -> Option<(AnchorCommand, Instant)> {
        let first = self.lead.unwrap_or(AnchorSideId::Caller);
        for side in [first, first.other()] {
            if let Some((statement, at)) = self.side(side).take() {
                let command = match statement {
                    Statement::Far(far) => AnchorCommand::Far(far),
                    Statement::Unaddressed => {
                        AnchorCommand::Unaddressed(Unaddressed::new(name, side))
                    }
                };
                return Some((command, at));
            }
        }
        let (release, at) = self.release.take()?;
        Some((AnchorCommand::Release(release), at))
    }

    /// Whether `command`, whose send failed, is still to be sent: a release
    /// always, a statement unless a newer statement of its side or the
    /// name's release took its place, or the name is held.
    fn still_owed(&self, command: &AnchorCommand) -> bool {
        match command {
            AnchorCommand::Release(_) => true,
            _ if self.released || self.held => false,
            AnchorCommand::Far(far) => !self.stated(far.side),
            AnchorCommand::Unaddressed(unaddressed) => !self.stated(unaddressed.side),
        }
    }

    /// `command`, handed over at `at`, whose send failed, queued again
    /// when it is still to be sent ([`still_owed`](Self::still_owed)).
    fn put_back(&mut self, command: AnchorCommand, at: Instant) {
        if !self.still_owed(&command) {
            return;
        }
        match command {
            AnchorCommand::Release(release) => self.release = Some((release, at)),
            AnchorCommand::Far(far) => {
                let side = far.side;
                *self.side(side) = Some((Statement::Far(far), at));
            }
            AnchorCommand::Unaddressed(unaddressed) => {
                *self.side(unaddressed.side) = Some((Statement::Unaddressed, at));
            }
        }
    }

    /// Give up the queued commands of `name` handed over at or before
    /// `cutoff`.
    fn give_up_older(&mut self, name: &Arc<str>, cutoff: Instant, given_up: &mut GivenUp) {
        let stale = |at: Instant| at <= cutoff;
        for side in [AnchorSideId::Caller, AnchorSideId::Callee] {
            if self.side(side).take_if(|(_, at)| stale(*at)).is_some() {
                given_up.statements += 1;
            }
        }
        if self.release.take_if(|(_, at)| stale(*at)).is_some() {
            given_up.releases.push(name.clone());
        }
    }

    /// Its commands, `name`'s, queued and in flight, counted as given up; a
    /// send in flight already abandoned is not counted again.
    fn give_up(&self, name: &Arc<str>, given_up: &mut GivenUp) {
        if self.release.is_some() {
            given_up.releases.push(name.clone());
        }
        given_up.statements += u64::from(self.caller.is_some()) + u64::from(self.callee.is_some());
        if let Some(sending) = self.sending.as_ref().filter(|sending| !sending.abandoned) {
            given_up.count(name, &sending.command);
        }
    }

    /// Drop what it has queued and abandon its send in flight, if any;
    /// whether a send is in flight. The name stays known with its send
    /// alone, a release keeping it released, so it sends nothing more
    /// until that send settles.
    fn abandon(&mut self) -> bool {
        let Some(mut sending) = self.sending.take() else { return false };
        sending.abandoned = true;
        let released = matches!(sending.command, AnchorCommand::Release(_));
        let held = self.held;
        *self = Self { released, held, sending: Some(sending), ..Self::new(self.seq) };
        true
    }
}

/// A command taken out of the queue to be sent, and the ticket its settle
/// names.
pub(super) struct Taken {
    pub(super) name: Arc<str>,
    pub(super) ticket: u64,
    pub(super) command: AnchorCommand,
}

/// What the dispatcher does next.
pub(super) enum Next {
    Send(Taken),
    /// Nothing to send before this instant (or before a wake, when `None`).
    Wait(Option<Instant>),
}

/// Why the queue refuses a new opening.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// It holds its cap of names.
    Full,
    /// More than `admit_pending` commands wait, or the oldest waited more
    /// than `admit_wait`.
    Behind,
}

/// The queue's state. See the module doc.
#[derive(Default)]
pub(super) struct State {
    pending: HashMap<Arc<str>, Pending>,
    ages: BTreeMap<Key, Arc<str>>,
    ready: BTreeMap<Key, Arc<str>>,
    seq: u64,
    /// Commands queued, not in flight.
    queued: usize,
    /// Names with a command in flight, `abandoned` of them given up by an
    /// exit while their send runs.
    in_flight: usize,
    abandoned: usize,
    /// Rounds of failed sends in a row with no send answered since each
    /// started, the last backed off at `backed_off_at`, and no send of any
    /// name before `retry_at`.
    failures: u32,
    backed_off_at: Option<Instant>,
    retry_at: Option<Instant>,
    /// When a send was last answered.
    last_answer: Option<Instant>,
    /// The openings missed and still awaited for their late answer.
    pub(super) late_opens: Vec<Late>,
    /// The worker crashed: nothing is sent, flushed or waited for.
    pub(super) stopped: bool,
    pub(super) counts: RelayCounts,
    /// The names whose release was given up since the queue last took them
    /// ([`take_given_up`](Self::take_given_up)).
    given_up_releases: Vec<Arc<str>>,
}

impl State {
    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    /// Apply `change` to `name`'s entry, then restate its keys and the
    /// queued count, forgetting it once it has nothing queued or in flight.
    fn edit<R>(&mut self, name: &Arc<str>, change: impl FnOnce(&mut Pending) -> R) -> Option<R> {
        let pending = self.pending.get_mut(name)?;
        let before = pending.queued();
        let out = change(pending);
        self.queued = self.queued.saturating_sub(before) + pending.queued();
        self.index(name);
        Some(out)
    }

    fn index(&mut self, name: &Arc<str>) {
        let Some(pending) = self.pending.get_mut(name) else { return };
        let oldest = pending.oldest();
        let age = oldest.map(|at| (at, pending.seq));
        let sendable = oldest.filter(|_| pending.sending.is_none() && !pending.held);
        let ready =
            sendable.map(|at| (pending.cool_until.map_or(at, |until| until.max(at)), pending.seq));
        let idle = oldest.is_none() && pending.sending.is_none() && !pending.held;
        let old_age = std::mem::replace(&mut pending.age_key, age);
        let old_ready = std::mem::replace(&mut pending.ready_key, ready);
        rekey(&mut self.ages, old_age, age, name);
        rekey(&mut self.ready, old_ready, ready, name);
        if idle {
            self.pending.remove(name);
        }
    }

    /// Queue `command`, handed over at `now`.
    pub(super) fn push(&mut self, command: AnchorCommand, now: Instant) {
        let name = self.entry(command.session());
        if matches!(command, AnchorCommand::Release(_)) {
            self.late_opens.iter_mut().filter(|late| late.name == name).for_each(|late| {
                late.released = true;
            });
        }
        self.edit(&name, |pending| pending.take(command, now));
    }

    /// Queue `release` ([`take_again`](Pending::take_again)), handed over at
    /// `now`.
    pub(super) fn release_again(&mut self, release: AnchorCommand, now: Instant) {
        let name = self.entry(release.session());
        self.edit(&name, |pending| pending.take_again(release, now));
    }

    /// The opening of `name`, missed, is awaited from now on.
    pub(super) fn await_late(&mut self, name: Arc<str>) {
        let released = self.pending.get(&name).is_some_and(|pending| pending.released);
        self.late_opens.push(Late { name, released });
    }

    /// Whether a release of `name`, its opening awaited, was handed over.
    pub(super) fn is_released(&self, name: &str) -> bool {
        self.late_opens.iter().any(|late| &*late.name == name && late.released)
    }

    /// The name of `session`, its entry made where it has none.
    fn entry(&mut self, session: &str) -> Arc<str> {
        if let Some((name, _)) = self.pending.get_key_value(session) {
            return name.clone();
        }
        let name: Arc<str> = Arc::from(session);
        let seq = self.next_seq();
        self.pending.insert(name.clone(), Pending::new(seq));
        name
    }

    /// Hold `session`'s commands, its queued statements dropped.
    pub(super) fn hold(&mut self, session: &str) {
        let name = self.entry(session);
        self.edit(&name, |pending| {
            pending.held = true;
            pending.caller = None;
            pending.callee = None;
        });
    }

    /// Let `name`'s commands go.
    pub(super) fn let_go(&mut self, name: &Arc<str>) {
        self.edit(name, |pending| pending.held = false);
    }

    /// Whether `name` has a command in flight.
    pub(super) fn is_sending(&self, name: &str) -> bool {
        self.pending.get(name).is_some_and(|pending| pending.sending.is_some())
    }

    /// The next command to send at `now` with at most `limit` in flight, or
    /// until when to wait: the ready name whose key is oldest.
    pub(super) fn next(&mut self, now: Instant, limit: usize) -> Next {
        if self.stopped || self.in_flight >= limit {
            return Next::Wait(None);
        }
        if let Some(at) = self.retry_at.filter(|at| *at > now) {
            return Next::Wait(Some(at));
        }
        let Some((&(due, _), name)) = self.ready.first_key_value() else {
            return Next::Wait(None);
        };
        if due > now {
            return Next::Wait(Some(due));
        }
        let name = name.clone();
        let ticket = self.next_seq();
        match self.edit(&name, |pending| pending.send_next(&name, now, ticket)).flatten() {
            Some(command) => {
                self.in_flight += 1;
                Next::Send(Taken { name, ticket, command })
            }
            None => Next::Wait(None),
        }
    }

    /// `name`'s send `ticket` was answered at `now`: the relay answers, so
    /// no backoff stands, the name's own included. The command it settled,
    /// and whether an exit gave it up while it ran; `None` when `ticket` is
    /// not the name's send in flight.
    pub(super) fn answered(
        &mut self,
        name: &Arc<str>,
        ticket: u64,
        now: Instant,
    ) -> Option<(AnchorCommand, bool)> {
        let settled = self.edit(name, |pending| {
            let sending = pending.sending.take_if(|sending| sending.ticket == ticket)?;
            pending.failures = 0;
            pending.failing_since = None;
            pending.cool_until = None;
            Some((sending.abandoned, sending.command))
        });
        let (abandoned, command) = settled.flatten()?;
        self.settled(abandoned);
        self.last_answer = Some(now);
        self.failures = 0;
        self.retry_at = None;
        Some((command, abandoned))
    }

    /// The names whose release was given up since the last take, each once.
    pub(super) fn take_given_up(&mut self) -> Vec<Arc<str>> {
        std::mem::take(&mut self.given_up_releases)
    }

    /// `name`'s send `ticket` failed at `now`. A send an exit abandoned
    /// only settles. Else the command is given up when its hand-over and
    /// the first of its name's failed sends in a row are both `retry` or
    /// more before, and counted when it was still to be sent; else it is
    /// queued again. The name backs off on its own failures in a row, and
    /// the whole queue does too when no send was answered since this one
    /// started, once per round: a send started before the queue last backed
    /// off doubles nothing. Then, when the last answered send is `retry` or
    /// more before, every queued command handed over `retry` or more before
    /// is given up.
    pub(super) fn failed(&mut self, name: &Arc<str>, ticket: u64, now: Instant, retry: Duration) {
        let answered = self.last_answer;
        let mut given_up = GivenUp::default();
        let failed = self.edit(name, |pending| {
            let sending = pending.sending.take_if(|sending| sending.ticket == ticket)?;
            if sending.abandoned {
                return Some(None);
            }
            pending.failures = pending.failures.saturating_add(1);
            pending.cool_until = Some(sip_clock::deadline::after(now, backoff(pending.failures)));
            let failing_since = *pending.failing_since.get_or_insert(now);
            if now.saturating_duration_since(sending.at.max(failing_since)) < retry {
                pending.put_back(sending.command, sending.at);
            } else if pending.still_owed(&sending.command) {
                given_up.count(name, &sending.command);
            }
            Some(Some(sending.started))
        });
        let Some(started) = failed.flatten() else { return };
        self.counts.failed_sends += 1;
        self.settled(started.is_none());
        let Some(started) = started else { return };
        let unanswered = answered.is_none_or(|answered| answered < started);
        let new_round = self.backed_off_at.is_none_or(|at| at < started);
        if unanswered && new_round {
            self.back_off(now);
        }
        self.give_up_unanswered(now, retry, &mut given_up);
        self.add_given_up(given_up);
    }

    /// A send in flight settled, `abandoned` by an exit or not.
    fn settled(&mut self, abandoned: bool) {
        self.in_flight = self.in_flight.saturating_sub(1);
        if abandoned {
            self.abandoned = self.abandoned.saturating_sub(1);
        }
    }

    /// The whole queue waits a backoff that doubles with each round in a
    /// row.
    pub(super) fn back_off(&mut self, now: Instant) {
        self.failures = self.failures.saturating_add(1);
        self.backed_off_at = Some(now);
        self.retry_at = Some(sip_clock::deadline::after(now, backoff(self.failures)));
    }

    /// Whether the whole queue waits a backoff at `now`.
    pub(super) fn backing_off(&self, now: Instant) -> bool {
        self.retry_at.is_some_and(|at| at > now)
    }

    /// When the relay answered no send for `retry` before `now`, give up
    /// every queued command handed over `retry` or more before.
    fn give_up_unanswered(&mut self, now: Instant, retry: Duration, given_up: &mut GivenUp) {
        let Some(cutoff) = now.checked_sub(retry) else { return };
        if self.last_answer.is_some_and(|answered| answered > cutoff) {
            return;
        }
        let stale: Vec<Arc<str>> =
            self.ages.range(..=(cutoff, u64::MAX)).map(|(_, name)| name.clone()).collect();
        for name in &stale {
            self.edit(name, |pending| pending.give_up_older(name, cutoff, given_up));
        }
    }

    /// Count what was given up, and keep the names of its releases for
    /// their records.
    fn add_given_up(&mut self, given_up: GivenUp) {
        let releases = given_up.release_count();
        self.counts.releases_given_up += releases;
        self.counts.statements_given_up += given_up.statements;
        self.given_up_releases.extend(given_up.releases);
        let total = releases + given_up.statements;
        if total > 0 {
            tracing::debug!(
                given_up = total,
                "relay commands given up past the retry bound; the reconciliation and the relay's \
                 timeouts take them"
            );
        }
    }

    /// Every send in flight failed at `now` (its dispatcher is gone); how
    /// many.
    pub(super) fn fail_in_flight(&mut self, now: Instant, retry: Duration) -> usize {
        let in_flight: Vec<(Arc<str>, u64)> = self
            .pending
            .iter()
            .filter_map(|(name, p)| p.sending.as_ref().map(|s| (name.clone(), s.ticket)))
            .collect();
        for (name, ticket) in &in_flight {
            self.failed(name, *ticket, now, retry);
        }
        in_flight.len()
    }

    /// No backoff stands, the queue's or any name's: everything queued may
    /// leave at `now`.
    pub(super) fn clear_backoff(&mut self, now: Instant) {
        self.failures = 0;
        self.backed_off_at = None;
        self.retry_at = None;
        let after_now = (Bound::Excluded((now, u64::MAX)), Bound::Unbounded);
        let cooling: Vec<Arc<str>> = self.ready.range(after_now).map(|(_, n)| n.clone()).collect();
        for name in &cooling {
            self.edit(name, |pending| pending.cool_until = None);
        }
    }

    /// Give up everything queued and in flight, and every opening awaited
    /// for its late answer, counted; how many. A send in flight is
    /// abandoned, not forgotten: its name sends nothing more until it
    /// settles, so a name never has two sends at once.
    pub(super) fn give_up_all(&mut self) -> usize {
        let mut given_up = GivenUp::default();
        for (name, pending) in &self.pending {
            pending.give_up(name, &mut given_up);
        }
        let late_opens = std::mem::take(&mut self.late_opens);
        given_up.releases.extend(late_opens.into_iter().map(|late| late.name));
        self.pending.retain(|_, pending| pending.abandon());
        self.ages.clear();
        self.ready.clear();
        self.queued = 0;
        self.abandoned = self.in_flight;
        let total = given_up.release_count() + given_up.statements;
        self.counts.releases_given_up += given_up.release_count();
        self.counts.statements_given_up += given_up.statements;
        self.given_up_releases.extend(given_up.releases);
        usize::try_from(total).unwrap_or(usize::MAX)
    }

    /// Whether a new opening may be tried at `now` under `bounds`.
    pub(super) fn admit(&self, now: Instant, bounds: &RelayBounds) -> Result<(), Refusal> {
        if self.pending.len() + self.late_opens.len() >= bounds.queue_cap {
            return Err(Refusal::Full);
        }
        if self.queued > bounds.admit_pending || self.oldest_wait(now) > bounds.admit_wait {
            return Err(Refusal::Behind);
        }
        Ok(())
    }

    /// Count an opening refused for `why`.
    pub(super) fn count_refused(&mut self, why: OpeningRefused) {
        let counts = &mut self.counts;
        let count = match why {
            OpeningRefused::QueueFull => &mut counts.refused_full,
            OpeningRefused::QueueBehind => &mut counts.refused_behind,
            OpeningRefused::BreakerOpen => &mut counts.refused_breaker_open,
            OpeningRefused::Unanswered => &mut counts.refused_unanswered,
            OpeningRefused::BudgetSpent => &mut counts.refused_budget_spent,
            OpeningRefused::ByRelay => &mut counts.refused_by_relay,
        };
        *count += 1;
    }

    /// How long the command that could be sent first has waited for a
    /// place: from its hand-over or the end of its name's own backoff,
    /// whichever is later. A command behind its name's backoff or its
    /// name's send in flight does not wait for a place; one behind a full
    /// pool or the whole queue's backoff does.
    fn oldest_wait(&self, now: Instant) -> Duration {
        self.ready
            .first_key_value()
            .map_or(Duration::ZERO, |(&(due, _), _)| now.saturating_duration_since(due))
    }

    /// What a flush still waits for: the commands queued and in flight, an
    /// abandoned send apart, and the openings awaited for their late
    /// answer; none once stopped.
    pub(super) fn unsent(&self) -> usize {
        match self.stopped {
            true => 0,
            false => {
                self.queued + self.in_flight.saturating_sub(self.abandoned) + self.late_opens.len()
            }
        }
    }

    /// The commands queued and in flight.
    #[cfg(test)]
    pub(super) fn commands(&self) -> usize {
        self.queued + self.in_flight
    }

    /// What the queue holds at `now`.
    pub(super) fn backlog(&self, now: Instant) -> RelayBacklog {
        RelayBacklog {
            waiting: self.queued,
            in_flight: self.in_flight,
            late_opens: self.late_opens.len(),
            oldest_wait: self.oldest_wait(now),
        }
    }
}

/// Move `name` in `index` from `old` to `new`.
fn rekey(index: &mut BTreeMap<Key, Arc<str>>, old: Option<Key>, new: Option<Key>, name: &Arc<str>) {
    if old == new {
        return;
    }
    if let Some(old) = old {
        index.remove(&old);
    }
    if let Some(new) = new {
        index.insert(new, name.clone());
    }
}

/// The wait after `failures` failed sends in a row.
fn backoff(failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(16);
    BACKOFF_INITIAL.saturating_mul(1 << doublings).min(BACKOFF_MAX)
}
