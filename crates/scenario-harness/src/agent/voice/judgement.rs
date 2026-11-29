//! The listener judgement: what a listener heard of its speaker in one call,
//! judged in windows of [`WINDOW`] against the reference clips by
//! `media-harness`'s classifier. A speaker that said its clip for at least
//! [`JUDGED_FROM`] is heard right when no window of what its listener heard
//! is another clip and at least [`COVERED`] of the windows its sends fill
//! are its own clip; one that said it for less is too short to judge, which
//! fails the run unless the test declared the call unjudged. A speaker that
//! never sent is heard right as no audio only when the test silenced it or
//! its listener holds the call; otherwise the descriptions kept it silent,
//! which fails the run with what they state.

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

/// The share of the windows a speaker's sends fill its listener hears as
/// its clip, as a fraction: what a call's last transit and an element that
/// released its ports at the BYE take from the end stays above it.
const COVERED: (usize, usize) = (3, 4);

/// The samples of one window.
fn window_samples() -> usize {
    let per_ms = usize::try_from(CLIP_SAMPLE_RATE / 1000).unwrap_or(8);
    per_ms.saturating_mul(usize::try_from(WINDOW.as_millis()).unwrap_or(400))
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
    /// What the listener heard of the speaker in its call, when it is not
    /// what the run expects.
    pub(super) fn misheard(&self) -> Option<String> {
        if self.listener.spoken_in(self.listener_call).unjudged {
            return None;
        }
        let spoken = self.speaker.spoken_in(self.speaker_call);
        if spoken.said.is_empty() {
            return self.silent(&spoken);
        }
        let said: Duration = spoken.said.iter().map(|(_, length)| *length).sum();
        if said < JUDGED_FROM {
            return Some(format!(
                "{}'s call {} is too short to judge: {} said its clip for {} ms, under the {} ms of one clip",
                self.listener.agent,
                self.call(),
                self.speaker.agent,
                said.as_millis(),
                JUDGED_FROM.as_millis()
            ));
        }
        self.judged(&spoken)
    }

    /// The listener's call, counted from one.
    fn call(&self) -> usize {
        self.listener_call.saturating_add(1)
    }

    /// The samples the listener heard in its call.
    fn heard(&self) -> Vec<i16> {
        let heard = self.listener.player.heard().pcm;
        let (from, until) = self.listener.span(self.listener_call);
        let until = until.map_or(heard.len(), |m| m.samples);
        heard.get(from.samples..until).unwrap_or_default().to_vec()
    }

    /// A speaker that never sent in its call: heard right when its listener
    /// heard no audio and the test kept it silent.
    fn silent(&self, spoken: &Spoken) -> Option<String> {
        let (listener, speaker) = (&self.listener, &self.speaker);
        let held = listener.spoken_in(self.listener_call).held;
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
        let samples = self.heard();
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

    /// A speaker that said its clip long enough: what its listener heard,
    /// window by window.
    fn judged(&self, spoken: &Spoken) -> Option<String> {
        let (listener, speaker) = (&self.listener, &self.speaker);
        let windows = Windows::of(&self.heard());
        let others = windows.matched.iter().filter(|(clip, _)| **clip != speaker.clip);
        if let Some((clip, count)) = others.max_by_key(|(_, count)| **count) {
            return Some(format!(
                "{} heard {clip}'s clip in {count} of {} windows of {} ms in its call {}, not {}'s own clip ({})",
                listener.agent,
                windows.total,
                WINDOW.as_millis(),
                self.call(),
                speaker.agent,
                speaker.clip
            ));
        }
        let own = spoken.said.iter().find(|(clip, _)| *clip == speaker.clip);
        let filled = own.map_or(0, |(_, length)| windows_in(*length));
        let heard = windows.matched.get(&speaker.clip).copied().unwrap_or(0);
        let (part, whole) = COVERED;
        (heard.saturating_mul(whole) < filled.saturating_mul(part)).then(|| {
            format!(
                "{} heard {}'s clip in {heard} windows of {} ms in its call {}, under {part}/{whole} of the {filled} windows {}'s sends fill",
                listener.agent,
                speaker.agent,
                WINDOW.as_millis(),
                self.call(),
                speaker.agent
            )
        })
    }
}

/// The whole windows `length` fills.
fn windows_in(length: Duration) -> usize {
    let windows = length.as_millis() / WINDOW.as_millis();
    usize::try_from(windows).unwrap_or(usize::MAX)
}

/// What the classifier made of each whole window of a listener's samples.
struct Windows {
    total: usize,
    matched: BTreeMap<ClipName, usize>,
}

impl Windows {
    fn of(samples: &[i16]) -> Self {
        let mut matched: BTreeMap<ClipName, usize> = BTreeMap::new();
        let mut total = 0usize;
        for window in samples.chunks_exact(window_samples()) {
            total = total.saturating_add(1);
            if let Some(clip) = classify(window, &ClassifyOptions::default()).matched {
                let count = matched.entry(clip).or_default();
                *count = count.saturating_add(1);
            }
        }
        Self { total, matched }
    }
}
