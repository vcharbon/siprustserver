//! What a leg's fold says: an address the system stated, what became of
//! each stream, and what the director is to do.

use std::net::SocketAddr;

/// An address the system stated on a leg: where its RTP and RTCP go, from
/// the recording's instant `at_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stated {
    pub rtp: SocketAddr,
    pub rtcp: Option<SocketAddr>,
    pub at_ms: u64,
}

/// What became of one stream an endpoint was to play.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Start {
    /// It played, after waiting `waited_ms` past its due instant `due_ms`
    /// for the system to state an address on the leg (0 where one was
    /// stated), and `replaced` the stream before it while that one still
    /// had packets to send. `ssrc` is the source its player gave it,
    /// `withheld` the packets due while its leg's direction was closed.
    Played {
        index: usize,
        due_ms: u64,
        waited_ms: u64,
        replaced: Option<usize>,
        ssrc: Option<u32>,
        withheld: u64,
    },
    /// It never played, for the reason `why`, having fallen due at
    /// `due_ms` where its step was met.
    Unplayed { index: usize, due_ms: Option<u64>, why: String },
    /// It fell due at `due_ms` and was still waiting when its leg's media
    /// ended, or the run did: it owed all it would have sent from then.
    Waited { index: usize, due_ms: u64 },
    /// Its leg's media ended before it was due.
    Ended { index: usize },
}

impl Start {
    /// The instant it fell due at, where it did.
    pub fn due_ms(&self) -> Option<u64> {
        match self {
            Start::Played { due_ms, .. } | Start::Waited { due_ms, .. } => Some(*due_ms),
            Start::Unplayed { due_ms, .. } => *due_ms,
            Start::Ended { .. } => None,
        }
    }

    /// The stream's index in the document's `media.streams`.
    pub fn index(&self) -> usize {
        match self {
            Start::Played { index, .. }
            | Start::Unplayed { index, .. }
            | Start::Waited { index, .. }
            | Start::Ended { index } => *index,
        }
    }
}

/// What the director does for the fold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Act {
    /// Play stream `index` to `to`, in place of what is left of the play
    /// before, under a new numbering where `restart`.
    Play { index: usize, to: SocketAddr, restart: bool },
    /// End what `socket` plays (`None` the leg's own), another socket's
    /// stream taking over toward `to`.
    Quiet { socket: Option<String>, to: SocketAddr },
    /// Send what is due from now on to `to`.
    Retarget(SocketAddr),
    /// End the play going on, its far party at `to`.
    Silence(SocketAddr),
    /// End the play going on and let go of the far party: nothing is sent,
    /// RTCP included, until an act names one again.
    Release,
    /// Withhold every packet due from now on, or send them again; a
    /// stranger's go on.
    Withhold(bool),
}
