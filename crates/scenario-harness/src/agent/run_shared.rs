//! What a harness shares with every agent it binds, in one allocation: the
//! ordinal source of the run's scripted steps and the run's media, whose
//! voices are built at the first media bind. An agent of a load binder holds
//! a counter of its own and no media.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use layer_harness::Recorder;
use sip_net_testkit::RecordingSignalingNetwork;

use super::RunVoices;

/// The run's step counter and media, shared by a harness and its agents.
#[derive(Default)]
pub(crate) struct RunShared {
    steps: AtomicU64,
    voices: Option<RunVoices>,
}

impl RunShared {
    /// What a harness whose run `recording` records on `recorder` shares:
    /// no step yet, and its media, no voice built.
    pub(crate) fn of_run(recording: RecordingSignalingNetwork, recorder: Recorder) -> Arc<Self> {
        let voices = Some(RunVoices::new(recording, recorder));
        Arc::new(Self { steps: AtomicU64::new(0), voices })
    }

    /// The ordinal of the next step, from one.
    pub(crate) fn next_step(&self) -> u64 {
        self.steps.fetch_add(1, Ordering::Relaxed).saturating_add(1)
    }

    /// The run's media, `None` for an agent of a load binder.
    pub(crate) fn voices(&self) -> Option<&RunVoices> {
        self.voices.as_ref()
    }

    /// The run's media of a harness, which always has it.
    #[track_caller]
    pub(crate) fn harness_voices(&self) -> &RunVoices {
        self.voices().expect("a harness shares its run's media with its agents")
    }
}
