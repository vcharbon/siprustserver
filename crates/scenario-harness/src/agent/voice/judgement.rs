//! The listener judgement: what a listener heard of its speaker in one call,
//! judged in windows of [`WINDOW`] against the reference clips by
//! `media-harness`'s classifier. A window of another clip than the
//! speaker's, the listener's own included, fails the run at once; the
//! windows run to the listener's next call, its BYE's packets in flight
//! included. The speaker owes its listener every span the test let it
//! speak (it says a clip, the test did not silence it, the listener did not
//! hold the call, the call is in force and not hung up). The judgement
//! measures what the listener lost of that by its hang-up, in milliseconds,
//! against the run's [`ListenerQuality`]: the audio frames the speaker sent
//! in time to be heard and the listener never took (each taken frame
//! counted once per SSRC, sequence number and timestamp), the windows it heard silent
//! or unclear, and the time the
//! descriptions in force closed against the test's wish. A speaker that
//! owed less than [`JUDGED_FROM`] is too short to judge, which fails the run
//! unless the test declared the call unjudged. A speaker that never sent is
//! heard right as no audio only when it owed nothing; otherwise the
//! descriptions kept it silent, which fails the run with what they state.
//! A listener whose player refused a source or dropped samples in the call,
//! past the bounds it keeps, cannot be judged, which fails the run naming
//! the bound.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use media_harness::player::Limits;
use media_harness::{classify, Classification, ClassifyOptions, ClipName, CLIP_SAMPLE_RATE};
use rtp_trace::MediaTrace;

use super::state::{CallSpan, Mark, Moment};
use super::timeline::uncovered;
use super::{frames, FarStated, Voice};

/// The length of one window of the judgement: the classifier tells each
/// reference clip from the others over any 400 ms of it, with a margin
/// near four times the one it asks, half its frames lost or not.
pub(super) const WINDOW: Duration = Duration::from_millis(400);

/// The least a speaker owes in a call for its listener to be judged: one
/// reference clip's length.
pub(super) const JUDGED_FROM: Duration = Duration::from_secs(2);

/// How much of what a speaker owed its listener may lose: up to
/// `reported_up_to` the run passes and the figure is reported; past it, up
/// to `fails_past`, the run passes and reports a degradation; past
/// `fails_past` the run fails. A run sets its own with
/// [`Harness::listener_quality`](crate::Harness::listener_quality).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListenerQuality {
    pub reported_up_to: Duration,
    pub fails_past: Duration,
}

impl ListenerQuality {
    /// 200 ms lost passes unnoticed, as a listener hears it; up to 500 ms is
    /// a degradation; more fails.
    pub const DEFAULT: ListenerQuality = ListenerQuality {
        reported_up_to: Duration::from_millis(200),
        fails_past: Duration::from_millis(500),
    };

    /// The level of a judgement that measured `lost`.
    fn level(&self, lost: Duration) -> Level {
        if lost > self.fails_past {
            Level::Fails
        } else if lost > self.reported_up_to {
            Level::Degraded
        } else {
            Level::Heard
        }
    }
}

impl Default for ListenerQuality {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// How a listener's judgement ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Level {
    /// Heard within what passes unnoticed: the figure is reported.
    Heard,
    /// Heard degraded: the run passes and reports it.
    Degraded,
    /// The run fails.
    Fails,
}

/// One listener's judgement: its level and what it states.
#[derive(Debug, Clone)]
pub(super) struct Judged {
    pub(super) level: Level,
    pub(super) detail: String,
}

impl Judged {
    fn fails(detail: String) -> Self {
        Self { level: Level::Fails, detail }
    }
}

/// The samples of one window.
fn window_samples() -> usize {
    per_ms().saturating_mul(usize::try_from(WINDOW.as_millis()).unwrap_or(400))
}

/// The samples of one millisecond.
fn per_ms() -> usize {
    usize::try_from(CLIP_SAMPLE_RATE / 1000).unwrap_or(8)
}

/// What a description that closed a speaker states.
fn stated(far: FarStated) -> String {
    match far {
        FarStated::Direction(direction) => format!("states a={}", direction.token()),
        FarStated::NoAddress => "states no address".to_string(),
    }
}

/// The time the descriptions closed a speaker against the test's wish and
/// its listener did not hold the call, and what the description that
/// closed it longest states.
#[derive(Debug, Clone, Copy)]
struct Closed {
    time: Duration,
    why: FarStated,
}

/// A listener hearing a speaker, each in one call of its own, by the index of
/// that call among those it took part in.
pub(super) struct Hearing {
    pub(super) listener: Arc<Voice>,
    pub(super) listener_call: usize,
    pub(super) speaker: Arc<Voice>,
    pub(super) speaker_call: usize,
}

/// The listener's call as the judgement reads it: what it did in it, and
/// when its next call began, with what it had heard by then.
struct Listening {
    call: CallSpan,
    next: Option<(Moment, Mark)>,
}

impl Hearing {
    /// What the listener heard of the speaker in its call, judged against
    /// `quality`, what the speaker owed counted up to the listener's
    /// hang-up less the path's `latency` (what could reach it by then) on
    /// the run's media `trace`, a span that lasts ending at `now_ms`.
    /// `None` when the test declared it unjudged, or when a speaker that
    /// owed nothing was heard silent.
    pub(super) fn judge(
        &self,
        quality: &ListenerQuality,
        latency: Option<Duration>,
        trace: &MediaTrace,
        now_ms: u64,
    ) -> Option<Judged> {
        let (call, next) = self.listener.call(self.listener_call)?;
        let listening = Listening { call, next };
        if listening.call.unjudged {
            return None;
        }
        if let Some(unkept) = self.unkept(&listening) {
            return Some(Judged::fails(unkept));
        }
        let (speaking, _) = self.speaker.call(self.speaker_call)?;
        let latency_ms = latency.map_or(0, |l| u64::try_from(l.as_millis()).unwrap_or(u64::MAX));
        let hung_up_ms = listening.call.hung_up.map(|(at, _)| at.ms);
        let reachable = hung_up_ms.map(|at| at.saturating_sub(latency_ms));
        let said = frames::said(trace, self.speaker.local, &speaking.said, reachable);
        let closed = closed(&speaking, &listening.call, reachable.unwrap_or(now_ms), now_ms);
        if said.is_empty() {
            return self.silent(&speaking, &listening, closed).map(Judged::fails);
        }
        let spoken: Duration = said.iter().map(|(_, length)| *length).sum();
        let owed = spoken.saturating_add(closed.map_or(Duration::ZERO, |c| c.time));
        if owed < JUDGED_FROM {
            let closing = closed.map_or(String::new(), |c| {
                format!(" and the descriptions closed it {} ms", c.time.as_millis())
            });
            return Some(Judged::fails(format!(
                "{}'s call {} is too short to judge: {} said its clip for {} ms{closing}, under the {} ms of one clip",
                self.listener.agent,
                self.call(),
                self.speaker.agent,
                spoken.as_millis(),
                JUDGED_FROM.as_millis()
            )));
        }
        let own = said.iter().find(|(clip, _)| *clip == self.speaker.clip);
        let said_own = own.map_or(Duration::ZERO, |(_, length)| *length);
        Some(self.measured(said_own, closed, &listening, trace, quality))
    }

    /// The listener's call, counted from one.
    fn call(&self) -> usize {
        self.listener_call.saturating_add(1)
    }

    /// What the listener's player kept no more in its call, past the
    /// bounds of what a listener keeps: the packets of a source past the
    /// sources it keeps, never read, or the samples past those it keeps,
    /// never kept. Either leaves audio the windows cannot judge, so the
    /// call cannot be judged; `None` when it kept all it heard.
    fn unkept(&self, listening: &Listening) -> Option<String> {
        let end = listening.next.map_or_else(|| Mark::of(&self.listener.player.heard()), |n| n.1);
        let from = listening.call.from;
        let limits = Limits::default();
        let refused = end.refused_sources.saturating_sub(from.refused_sources);
        let dropped = end.pcm_dropped.saturating_sub(from.pcm_dropped);
        let what = if refused > 0 {
            format!(
                "refused {refused} packets of sources past the {} sources it keeps",
                limits.sources
            )
        } else if dropped > 0 {
            let seconds = limits.pcm_samples / per_ms() / 1000;
            format!(
                "dropped {dropped} samples past the {} it keeps, {seconds} s",
                limits.pcm_samples
            )
        } else {
            return None;
        };
        Some(format!(
            "{} cannot be judged in its call {}: its player {what}",
            self.listener.agent,
            self.call()
        ))
    }

    /// The samples the listener heard in its call, and how many of them it
    /// heard by its hang-up, all when it never hung up.
    fn heard(&self, listening: &Listening) -> (Vec<i16>, usize) {
        let heard = self.listener.player.heard().pcm;
        let from = listening.call.from.samples;
        let until = listening.next.map_or(heard.len(), |(_, mark)| mark.samples);
        let samples = heard.get(from..until).unwrap_or_default().to_vec();
        let by_hang_up = listening.call.hung_up.map(|(_, mark)| mark.samples.saturating_sub(from));
        let by_hang_up = by_hang_up.unwrap_or(samples.len()).min(samples.len());
        (samples, by_hang_up)
    }

    /// A speaker that sent nothing in its call: heard right when it owed
    /// nothing and its listener heard no audio.
    fn silent(
        &self,
        speaking: &CallSpan,
        listening: &Listening,
        closed: Option<Closed>,
    ) -> Option<String> {
        let (listener, speaker) = (&self.listener, &self.speaker);
        let unstated = speaking.far.is_none() && speaking.lets_speak;
        if closed.is_some() || unstated {
            let what = closed.map_or("is in force for none".to_string(), |c| stated(c.why));
            return Some(format!(
                "{} sent nothing in its call {}, though the test let it speak: the description it took from {} {what}",
                speaker.agent,
                self.speaker_call.saturating_add(1),
                listener.agent
            ));
        }
        let (samples, _) = self.heard(listening);
        let verdict = classify(&samples, &ClassifyOptions::default());
        let audible =
            matches!(verdict.classification, Classification::Matched | Classification::Ambiguous);
        audible.then(|| {
            let what = match verdict.matched {
                Some(clip) => format!("{clip}'s clip"),
                None => format!("{:?}", verdict.classification),
            };
            format!(
                "{} heard {what} in its call {} where {} said nothing",
                listener.agent,
                self.call(),
                speaker.agent
            )
        })
    }

    /// A speaker that owed long enough: another clip in any window of the
    /// call fails; else what the listener lost of the `said_own` of its own
    /// clip it sent in time to be heard and of the time `closed`, against
    /// `quality`.
    fn measured(
        &self,
        said_own: Duration,
        closed: Option<Closed>,
        listening: &Listening,
        trace: &MediaTrace,
        quality: &ListenerQuality,
    ) -> Judged {
        let (listener, speaker) = (&self.listener, &self.speaker);
        let (samples, by_hang_up) = self.heard(listening);
        let windows = Windows::of(&samples);
        let others =
            windows.matched(usize::MAX).into_iter().filter(|(clip, _)| *clip != speaker.clip);
        if let Some((clip, count)) = others.max_by_key(|(_, count)| *count) {
            let whose = if clip == listener.clip {
                "its own clip".to_string()
            } else {
                format!("{clip}'s clip")
            };
            return Judged::fails(format!(
                "{} heard {whose} in {count} of {} windows of {} ms in its call {}, not {}'s own clip ({})",
                listener.agent,
                windows.verdicts.len(),
                WINDOW.as_millis(),
                self.call(),
                speaker.agent,
                speaker.clip
            ));
        }
        let hung_up_ms = listening.call.hung_up.map(|(at, _)| at.ms);
        let until = listening.next.map(|(at, _)| at.stamp);
        let heard =
            frames::heard(trace, listener.local, listening.call.at.stamp, until, hung_up_ms);
        let lost = Lost::of(said_own, heard, by_hang_up, &windows, speaker.clip, closed);
        let measure = match closed {
            None => format!(
                "{} ms lost of the {} ms {} said in time to be heard ({} ms never heard, {} ms heard silent or unclear)",
                lost.total().as_millis(),
                said_own.as_millis(),
                speaker.agent,
                lost.never_heard.as_millis(),
                lost.unclear.as_millis()
            ),
            Some(closed) => format!(
                "{} ms lost of the {} ms {} owed in time to be heard ({} ms never heard, {} ms heard silent or unclear, {} ms closed though the test let it speak: the description {} took from {} {})",
                lost.total().as_millis(),
                said_own.saturating_add(closed.time).as_millis(),
                speaker.agent,
                lost.never_heard.as_millis(),
                lost.unclear.as_millis(),
                closed.time.as_millis(),
                speaker.agent,
                listener.agent,
                stated(closed.why)
            ),
        };
        let figure = format!(
            "{} heard {}'s clip in its call {}: {measure}",
            listener.agent,
            speaker.agent,
            self.call()
        );
        let level = quality.level(lost.total());
        let detail = match level {
            Level::Heard => figure,
            Level::Degraded => format!(
                "degraded: {figure}, past the {} ms that pass unnoticed",
                quality.reported_up_to.as_millis()
            ),
            Level::Fails => format!(
                "{figure}, past the {} ms the judgement accepts",
                quality.fails_past.as_millis()
            ),
        };
        Judged { level, detail }
    }
}

/// The time the descriptions closed `speaking` against the test's wish up to
/// `cut_ms`, less the spans `listening` held the call, a span that lasts
/// ending at `now_ms`; `None` when there is none.
fn closed(speaking: &CallSpan, listening: &CallSpan, cut_ms: u64, now_ms: u64) -> Option<Closed> {
    let holding = listening.holding.spans();
    let each = speaking.closed.spans().iter().map(|span| {
        let time = uncovered(std::slice::from_ref(span), holding, cut_ms, now_ms);
        (time, span.what)
    });
    let total: u64 = each.clone().map(|(time, _)| time).sum();
    let (_, why) = each.max_by_key(|(time, _)| *time)?;
    (total > 0).then(|| Closed { time: Duration::from_millis(total), why })
}

/// What a listener lost of what its speaker owed it: the time of the audio
/// frames of its own clip the speaker sent in time to be heard that the
/// listener did not take by its hang-up, the time of the whole windows
/// heard by then that are not the speaker's clip, and the time the
/// descriptions closed the speaker against the test's wish.
struct Lost {
    never_heard: Duration,
    unclear: Duration,
    closed: Duration,
}

impl Lost {
    fn of(
        said: Duration,
        heard: Duration,
        by_hang_up: usize,
        windows: &Windows,
        clip: ClipName,
        closed: Option<Closed>,
    ) -> Self {
        let never_heard = said.saturating_sub(heard);
        let judged = by_hang_up / window_samples();
        let own = windows.matched(judged).into_iter().find(|(c, _)| *c == clip);
        let unclear = judged.saturating_sub(own.map_or(0, |(_, count)| count));
        let unclear = WINDOW.saturating_mul(u32::try_from(unclear).unwrap_or(u32::MAX));
        let closed = closed.map_or(Duration::ZERO, |c| c.time);
        Self { never_heard, unclear, closed }
    }

    fn total(&self) -> Duration {
        self.never_heard.saturating_add(self.unclear).saturating_add(self.closed)
    }
}

/// What the classifier made of each whole window of a listener's samples,
/// in order.
struct Windows {
    verdicts: Vec<Option<ClipName>>,
}

impl Windows {
    fn of(samples: &[i16]) -> Self {
        let verdicts = samples
            .chunks_exact(window_samples())
            .map(|window| classify(window, &ClassifyOptions::default()).matched)
            .collect();
        Self { verdicts }
    }

    /// How many of the first `windows` each clip was matched in.
    fn matched(&self, windows: usize) -> Vec<(ClipName, usize)> {
        let mut matched: BTreeMap<ClipName, usize> = BTreeMap::new();
        for clip in self.verdicts.iter().take(windows).flatten() {
            let count = matched.entry(*clip).or_default();
            *count = count.saturating_add(1);
        }
        matched.into_iter().collect()
    }
}
