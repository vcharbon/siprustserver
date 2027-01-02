//! The crate's restarted long-lived tasks (ADR-0051 §5): the reply reader,
//! whose state (the endpoint, the requests awaiting a reply) lives in the
//! control channel a new run takes over, and the callbacks' confirmer, whose
//! queue a new run takes over; a run of either that panics is counted under
//! its name and made again.

use task_restart::Restarts;

/// The task reading the relay's replies.
pub const READER: &str = "rtpengine_reader";

/// The task confirming the relay's callbacks.
pub const CONFIRMER: &str = "rtpengine_confirmer";

/// Every task name, in counter order: the `task` label's values.
pub const TASKS: [&str; 2] = [READER, CONFIRMER];

/// The restarts of the crate's tasks in this process.
pub static RESTARTS: Restarts<{ TASKS.len() }> = Restarts::new(TASKS);
