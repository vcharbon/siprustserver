//! The numbers a source's packets leave under toward a secured side.

use std::time::Duration;

/// How long a source's numbering must be silent before another one under the
/// same SSRC takes its place: provisional.
pub const RESTART_SILENCE: Duration = Duration::from_millis(100);
