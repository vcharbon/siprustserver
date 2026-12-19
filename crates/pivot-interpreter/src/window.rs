//! How long a run keeps its endpoints past the start of its settle, and who
//! is told the instant its flow settled within it (§10).

use std::sync::Arc;
use std::time::Duration;

/// The run's window: for `span` past the start of its settle it keeps its
/// endpoints and judges what reaches them as it does within the settle (a
/// retransmission its transaction layer absorbs is recorded, anything else
/// fails a run whose flow succeeded). `opened` is told once, the first
/// instant the run settled, and never where it does not.
#[derive(Clone, Default)]
pub struct Window {
    pub span: Duration,
    pub opened: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl Window {
    /// A run whose endpoints are its own alone: it ends once it settled, and
    /// tells nobody.
    pub const NONE: Window = Window { span: Duration::ZERO, opened: None };
}
