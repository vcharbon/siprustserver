//! The crate's restarted long-lived task (ADR-0051 §5): the reply reader,
//! whose state (the endpoint, the requests awaiting a reply) lives in the
//! channel a new run takes over, so a run that panics is counted under its
//! name and made again.

use task_restart::Restarts;

/// The task reading the relay's replies.
pub const READER: &str = "rtpengine_reader";

/// Every task name, in counter order: the `task` label's values.
pub const TASKS: [&str; 1] = [READER];

/// The restarts of the crate's tasks in this process.
pub static RESTARTS: Restarts<{ TASKS.len() }> = Restarts::new(TASKS);
