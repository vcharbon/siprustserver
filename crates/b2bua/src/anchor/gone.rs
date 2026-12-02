//! A relay session gone: the internal event that tells the call
//! ([`session_gone`], folded by the core rule of
//! [`b2bua_core::anchor::GONE_TOPIC`], which ends the call), where the engine
//! learnt it ([`GoneSource`]), what the router's gate made of it
//! ([`GoneOutcome`]), and their counts ([`SessionsGone`]). The event names
//! the session, the incarnation of the call it was opened for, so it reaches
//! that call alone.

use b2bua_core::anchor::GONE_TOPIC;
use b2bua_sdk::event::CallEvent;

/// Where the engine learnt that the relay no longer holds a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GoneSource {
    /// The relay answered a far address that it holds no session of that
    /// name.
    NotHeld,
    /// The host delivered the relay's notice that it let the session go
    /// ([`NoticeSender::gone`](super::NoticeSender::gone)).
    Notice,
}

impl GoneSource {
    /// Every source, in the order of [`SessionsGone::rows`].
    pub const ALL: [Self; 2] = [Self::NotHeld, Self::Notice];

    /// The source's name: the event's outcome and the label of its count.
    pub fn label(self) -> &'static str {
        match self {
            Self::NotHeld => "not_held",
            Self::Notice => "notice",
        }
    }

    fn of(label: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|source| source.label() == label)
    }

    fn index(self) -> usize {
        match self {
            Self::NotHeld => 0,
            Self::Notice => 1,
        }
    }
}

/// What the router's gate made of a session gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GoneOutcome {
    /// The gate passed it to the rule chain on the live call of that
    /// incarnation, resident here: counted before the turn runs. The call
    /// ends in every path: by the rule, or, when the turn trips a per-call
    /// cap, by the reaper's verdict, under that verdict's reason.
    Ended,
    /// No call of that `call_ref` is resident here: dropped.
    NoCall,
    /// The resident call is held for a later readiness, not served yet:
    /// dropped.
    Parked,
    /// The resident call is another incarnation of the `call_ref`: dropped.
    OtherIncarnation,
    /// The call already ends: dropped, its teardown going on.
    Ending,
}

impl GoneOutcome {
    /// Every outcome, in the order of [`SessionsGone::rows`].
    pub const ALL: [Self; 5] =
        [Self::Ended, Self::NoCall, Self::Parked, Self::OtherIncarnation, Self::Ending];

    /// The outcome's name: the label of its count.
    pub fn label(self) -> &'static str {
        match self {
            Self::Ended => "ended",
            Self::NoCall => "no_call",
            Self::Parked => "parked",
            Self::OtherIncarnation => "other_incarnation",
            Self::Ending => "ending",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Ended => 0,
            Self::NoCall => 1,
            Self::Parked => 2,
            Self::OtherIncarnation => 3,
            Self::Ending => 4,
        }
    }
}

/// The sessions gone a worker counted, by source and outcome.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionsGone {
    counts: [[u64; GoneOutcome::ALL.len()]; GoneSource::ALL.len()],
}

impl SessionsGone {
    /// The sessions gone learnt from `source` whose gate came to `outcome`.
    pub fn get(&self, source: GoneSource, outcome: GoneOutcome) -> u64 {
        let row = self.counts.get(source.index());
        row.and_then(|row| row.get(outcome.index())).copied().unwrap_or_default()
    }

    /// Every count, each source's outcomes in the order of
    /// [`GoneOutcome::ALL`], the sources in the order of [`GoneSource::ALL`].
    pub fn rows(&self) -> impl Iterator<Item = (GoneSource, GoneOutcome, u64)> + '_ {
        GoneSource::ALL.into_iter().flat_map(move |source| {
            GoneOutcome::ALL
                .into_iter()
                .map(move |outcome| (source, outcome, self.get(source, outcome)))
        })
    }

    /// These counts, the one of `source` and `outcome` set to `n`: counts
    /// stated by a reader that did not take them, as a host's exposition
    /// test states them.
    pub fn with(mut self, source: GoneSource, outcome: GoneOutcome, n: u64) -> Self {
        let row = self.counts.get_mut(source.index());
        if let Some(count) = row.and_then(|row| row.get_mut(outcome.index())) {
            *count = n;
        }
        self
    }

    /// One more session gone from `source` to `outcome`.
    pub(crate) fn add(&mut self, source: GoneSource, outcome: GoneOutcome) {
        let row = self.counts.get_mut(source.index());
        if let Some(count) = row.and_then(|row| row.get_mut(outcome.index())) {
            *count = count.saturating_add(1);
        }
    }
}

/// What a session-gone event states: its source and the session it names.
pub(crate) struct Gone<'a> {
    pub(crate) source: GoneSource,
    pub(crate) session: &'a str,
}

/// The event that tells the call `session` names, its incarnation, that the
/// relay no longer holds it, learnt from `source`; `None` for a name that is
/// no incarnation (`{call_ref}#{mark}`).
pub fn session_gone(session: &str, source: GoneSource) -> Option<CallEvent> {
    let (call_ref, _mark) = session.rsplit_once('#')?;
    Some(CallEvent::InternalEvent {
        call_ref: call_ref.to_string(),
        topic: GONE_TOPIC.to_string(),
        outcome: source.label().to_string(),
        payload: serde_json::Value::Null,
        body: Vec::new(),
        incarnation: Some(session.to_string()),
    })
}

/// Whether `event` tells a call that its relay session is gone.
pub(crate) fn is_gone(event: &CallEvent) -> bool {
    matches!(event, CallEvent::InternalEvent { topic, .. } if topic == GONE_TOPIC)
}

/// What `event`, a session-gone event, states; `None` for any other event,
/// and for one whose source or session does not read.
pub(crate) fn of(event: &CallEvent) -> Option<Gone<'_>> {
    let CallEvent::InternalEvent { topic, outcome, incarnation, .. } = event else { return None };
    if topic != GONE_TOPIC {
        return None;
    }
    Some(Gone { source: GoneSource::of(outcome)?, session: incarnation.as_deref()? })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_event_names_the_call_and_the_session_and_reads_back() {
        let event = session_gone("w0|c@h|t#k3", GoneSource::NotHeld).expect("an incarnation");
        let CallEvent::InternalEvent { call_ref, outcome, .. } = &event else { panic!() };
        assert_eq!((call_ref.as_str(), outcome.as_str()), ("w0|c@h|t", "not_held"));
        let gone = of(&event).expect("it reads");
        assert_eq!((gone.source, gone.session), (GoneSource::NotHeld, "w0|c@h|t#k3"));
        assert!(is_gone(&event));
    }

    #[test]
    fn a_name_that_is_no_incarnation_makes_no_event() {
        assert!(session_gone("k3", GoneSource::NotHeld).is_none());
    }

    #[test]
    fn each_count_is_its_own_row() {
        let mut counts = SessionsGone::default();
        counts.add(GoneSource::NotHeld, GoneOutcome::Parked);
        counts.add(GoneSource::NotHeld, GoneOutcome::Parked);
        counts.add(GoneSource::NotHeld, GoneOutcome::Ended);
        counts.add(GoneSource::Notice, GoneOutcome::NoCall);
        let rows: Vec<_> = counts.rows().map(|(s, o, n)| (s.label(), o.label(), n)).collect();
        let expected = [
            ("not_held", "ended", 1),
            ("not_held", "no_call", 0),
            ("not_held", "parked", 2),
            ("not_held", "other_incarnation", 0),
            ("not_held", "ending", 0),
            ("notice", "ended", 0),
            ("notice", "no_call", 1),
            ("notice", "parked", 0),
            ("notice", "other_incarnation", 0),
            ("notice", "ending", 0),
        ];
        assert_eq!(rows, expected);
    }

    #[test]
    fn counts_stated_with_a_value_read_back_as_stated() {
        let stated = SessionsGone::default()
            .with(GoneSource::NotHeld, GoneOutcome::Ending, 7)
            .with(GoneSource::Notice, GoneOutcome::NoCall, 3);
        let rows: Vec<_> = stated.rows().filter(|(_, _, n)| *n > 0).collect();
        let expected = [
            (GoneSource::NotHeld, GoneOutcome::Ending, 7),
            (GoneSource::Notice, GoneOutcome::NoCall, 3),
        ];
        assert_eq!(rows, expected);
    }

    #[test]
    fn a_notice_names_its_source_and_reads_back() {
        let event = session_gone("w0|c@h|t#k3", GoneSource::Notice).expect("an incarnation");
        let CallEvent::InternalEvent { outcome, .. } = &event else { panic!() };
        assert_eq!(outcome, "notice");
        assert_eq!(of(&event).map(|gone| gone.source), Some(GoneSource::Notice));
    }
}
