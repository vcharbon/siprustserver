//! The listener judgement: what a listener heard of its speaker in one call,
//! judged in windows of [`WINDOW`] against the reference clips by
//! `media-harness`'s classifier. A window of another clip than the
//! speaker's, the listener's own included, fails the run at once. Over what
//! a speaker that said its clip for at least [`JUDGED_FROM`] said up to its
//! listener's hang-up, the judgement measures what its listener lost: the
//! time it never heard (cut at the start, lost on the way) and the windows
//! it heard silent or unclear, in milliseconds, against the run's
//! [`ListenerQuality`]. What it heard runs to its next call, so the packets
//! in flight at its BYE count as heard. One that said it for less is too
//! short to judge,
//! which fails the run unless the test declared the call unjudged. A
//! speaker that never sent is heard right as no audio only when the test
//! silenced it or its listener holds the call; otherwise the descriptions
//! kept it silent, which fails the run with what they state.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use media_harness::{classify, Classification, ClassifyOptions, ClipName, CLIP_SAMPLE_RATE};

use super::{FarStated, Spoken, Voice};

/// The length of one window of the judgement: the classifier tells each
/// reference clip from the others over any 400 ms of it, with a margin
/// near four times the one it asks, half its frames lost or not.
pub(super) const WINDOW: Duration = Duration::from_millis(400);

/// The least a speaker says in a call for its listener to be judged: one
/// reference clip's length.
pub(super) const JUDGED_FROM: Duration = Duration::from_secs(2);

/// How much of what a speaker said its listener may lose: up to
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

/// A listener hearing a speaker, each in one call of its own, by the index of
/// that call among those it took part in.
pub(super) struct Hearing {
    pub(super) listener: Arc<Voice>,
    pub(super) listener_call: usize,
    pub(super) speaker: Arc<Voice>,
    pub(super) speaker_call: usize,
}

impl Hearing {
    /// What the listener heard of the speaker in its call, judged against
    /// `quality`, what the speaker said counted up to the listener's
    /// hang-up less the path's `latency`: what could reach it by then.
    /// `None` when the test declared it unjudged, or when a speaker the
    /// test kept silent was heard silent.
    pub(super) fn judge(
        &self,
        quality: &ListenerQuality,
        latency: Option<Duration>,
    ) -> Option<Judged> {
        if self.listener.spoken_in(self.listener_call, None).unjudged {
            return None;
        }
        let hung_up = self.listener.hung_up(self.listener_call);
        let reachable =
            hung_up.map(|(at, _)| at.checked_sub(latency.unwrap_or_default()).unwrap_or(at));
        let spoken = self.speaker.spoken_in(self.speaker_call, reachable);
        if spoken.said.is_empty() {
            return self.silent(&spoken).map(Judged::fails);
        }
        let said: Duration = spoken.said.iter().map(|(_, length)| *length).sum();
        if said < JUDGED_FROM {
            return Some(Judged::fails(format!(
                "{}'s call {} is too short to judge: {} said its clip for {} ms, under the {} ms of one clip",
                self.listener.agent,
                self.call(),
                self.speaker.agent,
                said.as_millis(),
                JUDGED_FROM.as_millis()
            )));
        }
        Some(self.measured(&spoken, quality))
    }

    /// The listener's call, counted from one.
    fn call(&self) -> usize {
        self.listener_call.saturating_add(1)
    }

    /// The samples the listener heard in its call, and how many of them it
    /// heard by its hang-up, all when it never hung up.
    fn heard(&self) -> (Vec<i16>, usize) {
        let heard = self.listener.player.heard().pcm;
        let (from, until) = self.listener.span(self.listener_call);
        let until = until.map_or(heard.len(), |m| m.samples);
        let samples = heard.get(from.samples..until).unwrap_or_default().to_vec();
        let hung_up = self.listener.hung_up(self.listener_call);
        let by_hang_up = hung_up.map(|(_, mark)| mark.samples.saturating_sub(from.samples));
        let by_hang_up = by_hang_up.unwrap_or(samples.len()).min(samples.len());
        (samples, by_hang_up)
    }

    /// A speaker that never sent in its call: heard right when its listener
    /// heard no audio and the test kept it silent.
    fn silent(&self, spoken: &Spoken) -> Option<String> {
        let (listener, speaker) = (&self.listener, &self.speaker);
        let held = listener.spoken_in(self.listener_call, None).held;
        if !spoken.silenced && !held {
            let stated = match spoken.far {
                Some(FarStated::Direction(direction)) => format!("states a={}", direction.token()),
                Some(FarStated::NoAddress) => "states no address".to_string(),
                None => "is in force for none".to_string(),
            };
            return Some(format!(
                "{} sent nothing in its call {}, though the test let it speak: the description it took from {} {stated}",
                speaker.agent,
                self.speaker_call.saturating_add(1),
                listener.agent
            ));
        }
        let (samples, _) = self.heard();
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

    /// A speaker that said its clip long enough: another clip in any window
    /// of the call fails; else what the listener lost of what it said by
    /// its hang-up, against `quality`.
    fn measured(&self, spoken: &Spoken, quality: &ListenerQuality) -> Judged {
        let (listener, speaker) = (&self.listener, &self.speaker);
        let (samples, by_hang_up) = self.heard();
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
        let own = spoken.said.iter().find(|(clip, _)| *clip == speaker.clip);
        let said = own.map_or(Duration::ZERO, |(_, length)| *length);
        let lost = Lost::of(said, by_hang_up, &windows, speaker.clip);
        let figure = format!(
            "{} heard {}'s clip in its call {}: {} ms lost of the {} ms {} said in time to be heard ({} ms never heard, {} ms heard silent or unclear)",
            listener.agent,
            speaker.agent,
            self.call(),
            lost.total().as_millis(),
            said.as_millis(),
            speaker.agent,
            lost.never_heard.as_millis(),
            lost.unclear.as_millis()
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

/// What a listener lost of what its speaker said in time to be heard: the
/// time of the samples it did not hear by its hang-up, and the time of the
/// whole windows among them that are not the speaker's clip.
struct Lost {
    never_heard: Duration,
    unclear: Duration,
}

impl Lost {
    fn of(said: Duration, by_hang_up: usize, windows: &Windows, clip: ClipName) -> Self {
        let heard_ms = u64::try_from(by_hang_up / per_ms()).unwrap_or(u64::MAX);
        let never_heard = said.saturating_sub(Duration::from_millis(heard_ms));
        let judged = by_hang_up / window_samples();
        let own = windows.matched(judged).into_iter().find(|(c, _)| *c == clip);
        let unclear = judged.saturating_sub(own.map_or(0, |(_, count)| count));
        let unclear = WINDOW.saturating_mul(u32::try_from(unclear).unwrap_or(u32::MAX));
        Self { never_heard, unclear }
    }

    fn total(&self) -> Duration {
        self.never_heard.saturating_add(self.unclear)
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
