//! The run's voices as a harness and its agents share them, built at the
//! run's first media bind or player, and the listener judgement's findings
//! as the run's end reads them: judged once, each listener with the
//! [`ListenerQuality`] set for it, else the run's, each that fails the run
//! waived by a waiver of its rule, `listener-heard`, for its listener or
//! for any party.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use layer_harness::Recorder;
use media_harness::player::Player;
use sip_net_testkit::{RecordingSignalingNetwork, RfcFinding};

use super::quality::{Level, ListenerQuality};
use super::run::{lock, media_lane, Voices, LISTENER_DEGRADED};
use super::secured::SecuredParties;
use crate::agent::waiver::WaiverState;

/// The run's voices, never built for a run that binds none, what the
/// listener judgement accepts, and its findings once judged.
pub(crate) struct RunVoices {
    built: OnceLock<Voices>,
    recording: RecordingSignalingNetwork,
    recorder: Recorder,
    quality: Mutex<ListenerQuality>,
    by_listener: Mutex<BTreeMap<String, ListenerQuality>>,
    measure: Mutex<ListenerQuality>,
    quiet: AtomicBool,
    judged: OnceLock<Vec<(Level, RfcFinding)>>,
    outside: AtomicBool,
    viewed: AtomicBool,
    secured: SecuredParties,
}

impl RunVoices {
    /// The voices of the run `recording` records on `recorder`, not built,
    /// judged and measured with [`ListenerQuality::DEFAULT`].
    pub(crate) fn new(recording: RecordingSignalingNetwork, recorder: Recorder) -> Self {
        Self {
            built: OnceLock::new(),
            recording,
            recorder,
            quality: Mutex::new(ListenerQuality::DEFAULT),
            by_listener: Mutex::new(BTreeMap::new()),
            measure: Mutex::new(ListenerQuality::DEFAULT),
            quiet: AtomicBool::new(false),
            judged: OnceLock::new(),
            outside: AtomicBool::new(false),
            viewed: AtomicBool::new(false),
            secured: SecuredParties::default(),
        }
    }

    /// The parties whose media the run secures.
    pub(crate) fn secured(&self) -> &SecuredParties {
        &self.secured
    }

    /// The run's voices, once built.
    pub(crate) fn get(&self) -> Option<&Voices> {
        self.built.get()
    }

    /// The run's voices, built now if they were not.
    pub(crate) fn built(&self) -> &Voices {
        self.built.get_or_init(|| {
            let (recording, recorder) = (self.recording.clone(), self.recorder.clone());
            Voices::new(recording, recorder, self.outside(), self.secured.clone())
        })
    }

    /// The run's media binds reach their far parties outside the recording
    /// from now: refused once a voice, a player, a media bind or an element
    /// took the run's media view.
    #[track_caller]
    pub(crate) fn go_outside(&self) {
        assert!(
            self.get().is_none() && !self.viewed.load(Ordering::SeqCst),
            "the run's media goes outside the recording only before its first media bind"
        );
        self.outside.store(true, Ordering::SeqCst);
    }

    /// A media bind or an element takes the run's media view now: whether
    /// it is the outside view. The view is the run's for good from now.
    pub(crate) fn take_view(&self) -> bool {
        self.viewed.store(true, Ordering::SeqCst);
        self.outside()
    }

    /// Whether the run's media binds reach their far parties outside the
    /// recording.
    pub(crate) fn outside(&self) -> bool {
        self.outside.load(Ordering::SeqCst)
    }

    /// The listener judgement accepts `quality` from now.
    pub(crate) fn set_quality(&self, quality: ListenerQuality) {
        *lock(&self.quality) = quality;
    }

    /// The listener judgement accepts `quality` of the agent named
    /// `listener` from now, whatever it accepts of the others.
    pub(crate) fn set_quality_of(&self, listener: &str, quality: ListenerQuality) {
        lock(&self.by_listener).insert(listener.to_string(), quality);
    }

    /// The media measure accepts `quality` from now.
    pub(crate) fn set_measure_quality(&self, quality: ListenerQuality) {
        *lock(&self.measure) = quality;
    }

    /// What the media measure accepts.
    pub(crate) fn measure_quality(&self) -> ListenerQuality {
        *lock(&self.measure)
    }

    /// Every voice stops sending, for good: the run ends; nothing when none
    /// was built.
    pub(crate) fn quiet(&self) {
        self.quiet.store(true, Ordering::SeqCst);
        if let Some(voices) = self.get() {
            voices.quiet();
        }
    }

    /// Watch the refused sends of `player`, a simulated party's named
    /// `name`, on the run's ledger.
    pub(crate) fn watch(&self, name: &str, player: &Player) {
        self.built().watch(name, player);
    }

    /// Assert that no player met a refused send but those declared.
    pub(crate) fn check_sends(&self) {
        if let Some(voices) = self.get() {
            voices.check_sends();
        }
    }

    /// [`Voices::refused_findings`], none when no voice or player was
    /// built.
    pub(crate) fn refused_findings(&self) -> Vec<RfcFinding> {
        self.get().map(Voices::refused_findings).unwrap_or_default()
    }

    /// The listener judgement's findings with `waivers` applied, one per
    /// listener judged: a failure a waiver covers is advisory, its detail
    /// marked waived, and marks the waiver used. Judged once the voices are
    /// quiet, at the run's end, and judged anew at each call before.
    fn findings(&self, waivers: &[WaiverState]) -> Vec<(Level, RfcFinding)> {
        let judge = || {
            let quality = *lock(&self.quality);
            let by_listener = lock(&self.by_listener).clone();
            let of = |listener: &str| by_listener.get(listener).copied().unwrap_or(quality);
            self.get().map(|voices| voices.judgements(&of)).unwrap_or_default()
        };
        let fresh;
        let judged = if self.quiet.load(Ordering::SeqCst) {
            self.judged.get_or_init(judge)
        } else {
            fresh = judge();
            &fresh
        };
        judged
            .iter()
            .map(|(level, finding)| match covering(finding, waivers) {
                Some(waiver) if *level == Level::Fails => {
                    waiver.used.set(true);
                    let detail = format!("waived: {}", finding.detail);
                    (Level::Heard, RfcFinding { advisory: true, detail, ..finding.clone() })
                }
                _ => (*level, finding.clone()),
            })
            .collect()
    }

    /// The listener judgement's findings at `levels`, `waivers` applied.
    fn findings_at(&self, levels: &[Level], waivers: &[WaiverState]) -> Vec<RfcFinding> {
        let found = self.findings(waivers).into_iter().filter(|(level, _)| levels.contains(level));
        found.map(|(_, finding)| finding).collect()
    }

    /// The listener judgement's findings that fail the run.
    pub(crate) fn misheard_findings(&self, waivers: &[WaiverState]) -> Vec<RfcFinding> {
        self.findings_at(&[Level::Fails], waivers)
    }

    /// The listener judgement's findings that fail the run, then, of rule
    /// `listener-degraded` and advisory, those of a listener that heard
    /// its speaker degraded.
    pub(crate) fn collected_findings(&self, waivers: &[WaiverState]) -> Vec<RfcFinding> {
        self.findings_at(&[Level::Fails, Level::Degraded], waivers)
    }

    /// Every finding of the listener judgement, the figures of the
    /// listeners it passes included.
    pub(crate) fn listener_findings(&self, waivers: &[WaiverState]) -> Vec<RfcFinding> {
        self.findings_at(&[Level::Fails, Level::Degraded, Level::Heard], waivers)
    }

    /// The listener judgement's failure of the run named `run`: `None` when
    /// no listener judgement fails it, else a line per one that does.
    pub(crate) fn misheard_failure(&self, run: &str, waivers: &[WaiverState]) -> Option<String> {
        let wrong = self.misheard_findings(waivers);
        let lines: Vec<String> = wrong.into_iter().map(|f| f.detail).collect();
        (!lines.is_empty()).then(|| {
            format!("[{run}] red because the listener judgement failed:\n{}", lines.join("\n"))
        })
    }

    /// The lines the run named `run` prints of the listener judgements that
    /// pass it: a figure per listener, a degradation or a waiver marked.
    pub(crate) fn passing_lines(&self, run: &str, waivers: &[WaiverState]) -> Vec<String> {
        let passing = self.findings_at(&[Level::Degraded, Level::Heard], waivers);
        passing.into_iter().map(|f| format!("[{run}] listener judgement: {}", f.detail)).collect()
    }
}

/// Whether `finding`, returned by
/// [`finish_collecting`](crate::Harness::finish_collecting), gates the run:
/// all do but a listener's degradation.
pub fn collected_finding_gates(finding: &RfcFinding) -> bool {
    finding.rule != LISTENER_DEGRADED
}

/// The waiver of `waivers` that covers a listener judgement's `finding`:
/// one of its rule naming no party or the listener.
fn covering<'w>(finding: &RfcFinding, waivers: &'w [WaiverState]) -> Option<&'w WaiverState> {
    waivers.iter().find(|w| {
        let party = w.scope.party.as_deref();
        w.scope.rule == finding.rule && party.is_none_or(|p| media_lane(p) == finding.lane)
    })
}
