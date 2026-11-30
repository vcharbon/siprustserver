//! The lane's tap on the recording: each datagram a leg's recording takes,
//! as it takes it, and each step as it meets its datagram. What a lane runs
//! beside the flow (a leg's media, which starts at a step and follows the
//! descriptions the leg exchanges) reads the run from here; the tap decides
//! nothing of the run.

use pivot_schema::bundle::Dir;

/// What a lane is told of its legs' recording while the run goes on. Called
/// on the run's thread, inside the recording's call: it must not block.
pub trait LegTap: Send + Sync {
    /// `wire` crossed `leg` in `dir`, now: a send as it is sent, an arrival
    /// as it is read, a repeat included.
    fn datagram(&self, leg: &str, dir: Dir, wire: &[u8]);

    /// The step `step` of `leg` met its datagram now: a send's at its send,
    /// an expect's at its match.
    fn step(&self, leg: &str, step: &str);
}
