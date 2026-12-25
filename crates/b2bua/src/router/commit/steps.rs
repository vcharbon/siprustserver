//! Steps that each run whatever the others do (ADR-0020 X6): one that panics
//! costs what it alone does, and never unwinds past [`Steps::run`].

use std::future::Future;
use std::panic::AssertUnwindSafe;

use futures_util::FutureExt;

use crate::router::RouterCtx;

/// The steps run so far, and whether one of them panicked.
#[derive(Default)]
pub struct Steps {
    panicked: bool,
}

impl Steps {
    /// Run `step` to its end or its panic; `false` when it panicked.
    pub async fn run(&mut self, step: impl Future<Output = ()>) -> bool {
        let ran = AssertUnwindSafe(step).catch_unwind().await.is_ok();
        self.panicked |= !ran;
        ran
    }

    /// Whether a step panicked.
    pub fn panicked(&self) -> bool {
        self.panicked
    }

    /// Account for the steps of `call_ref`, all run: their panics are logged,
    /// `what` naming the steps, and counted as one handler panic. `true` when
    /// one panicked.
    pub fn close(self, ctx: &RouterCtx, call_ref: &str, what: &str) -> bool {
        if self.panicked {
            ctx.metrics.bump_handler_panic();
            tracing::error!(%call_ref, "{what} panicked: the rest of it ran");
        }
        self.panicked
    }
}
