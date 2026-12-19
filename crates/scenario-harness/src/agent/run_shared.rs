//! What a harness shares with every agent it binds, in one allocation: the
//! ordinal source of the run's scripted steps and the run's media, whose
//! voices are built at the first media bind. An agent of a load binder
//! counts its steps on its own and holds no media.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use layer_harness::Recorder;
use sip_net_testkit::RecordingSignalingNetwork;

use super::RunVoices;

/// The run's step counter and media, shared by a harness and its agents.
pub(crate) struct RunShared {
    steps: AtomicU64,
    voices: RunVoices,
}

impl RunShared {
    /// What a harness whose run `recording` records on `recorder` shares:
    /// no step yet, and its media, no voice built.
    pub(crate) fn of_run(recording: RecordingSignalingNetwork, recorder: Recorder) -> Arc<Self> {
        Arc::new(Self { steps: AtomicU64::new(0), voices: RunVoices::new(recording, recorder) })
    }

    /// The run's media.
    pub(crate) fn voices(&self) -> &RunVoices {
        &self.voices
    }
}

/// The ordinal source of an agent's scripted steps: its harness's, shared by
/// every agent the harness binds, or a counter of its own for an agent of a
/// load binder.
#[derive(Clone)]
pub(crate) enum StepCounter {
    Run(Arc<RunShared>),
    Own(Arc<AtomicU64>),
}

impl Default for StepCounter {
    /// A counter of the agent's own, no step yet.
    fn default() -> Self {
        Self::Own(Arc::default())
    }
}

impl StepCounter {
    /// The ordinal of the next step, from one.
    pub(crate) fn next_step(&self) -> u64 {
        let steps = match self {
            Self::Run(run) => &run.steps,
            Self::Own(own) => own.as_ref(),
        };
        steps.fetch_add(1, Ordering::Relaxed).saturating_add(1)
    }
}
