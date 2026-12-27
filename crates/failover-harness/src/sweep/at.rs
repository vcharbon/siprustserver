//! Where a cell is cut: at a turn point of its call, or in one of its
//! silences.

use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::turn_points::{HeldTurn, TurnAt, TurnPoints};

/// An instant inside a silence of the call: a time with no message of it on
/// any hop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SilentAt {
    /// The silence, numbered from 1 in the uncut run.
    pub silence: usize,
    /// How long after this instant the uncut call's next message leaves.
    pub before_the_next: Duration,
    /// The instant, from the call's placement.
    pub after_placement: Duration,
}

/// An instant from which a primary that stops exits in the middle of an exchange of the
/// call, whatever is on its way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExitAt {
    /// The exchange, numbered from 1 by the silence it ends.
    pub exchange: usize,
    /// How far into it the exit comes in the uncut run, from just before it begins.
    pub into: Duration,
    /// The instant the primary stops at, from the call's placement.
    pub after_placement: Duration,
}

/// Where a cell is cut.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum At {
    Turn(TurnAt),
    Silent(SilentAt),
    Exit(ExitAt),
}

impl From<TurnAt> for At {
    fn from(at: TurnAt) -> At {
        At::Turn(at)
    }
}

impl From<SilentAt> for At {
    fn from(at: SilentAt) -> At {
        At::Silent(at)
    }
}

impl At {
    /// The cut point's name in a cell's name: `t3-left`, or `q2-700ms`, 700 ms
    /// before the message that ends the second silence, or `x2-5ms`, its exit 5 ms
    /// into the exchange that follows.
    pub fn label(&self) -> String {
        match self {
            At::Turn(at) => at.label(),
            At::Silent(at) => format!("q{}-{}ms", at.silence, at.before_the_next.as_millis()),
            At::Exit(at) => format!("x{}-{}ms", at.exchange, at.into.as_millis()),
        }
    }

    /// Wait for this cut point from now, the call's placement, on.
    pub(super) fn awaited(self, turn_points: &TurnPoints) -> Awaited {
        match self {
            At::Turn(at) => Awaited::Turn(turn_points.arm(at)),
            At::Silent(at) => Awaited::Instant(Instant::now() + at.after_placement),
            At::Exit(at) => Awaited::Instant(Instant::now() + at.after_placement),
        }
    }
}

/// A cut point not reached yet.
pub(super) enum Awaited {
    Turn(oneshot::Receiver<HeldTurn>),
    Instant(Instant),
}

impl Awaited {
    /// The turn held at the cut point once it is reached; `None` at an instant,
    /// where none is held. Cancel-safe.
    pub(super) async fn reached(&mut self) -> Option<HeldTurn> {
        match self {
            Awaited::Turn(armed) => Some(armed.await.expect("the turn points keep the arm")),
            Awaited::Instant(at) => {
                tokio::time::sleep_until(*at).await;
                None
            }
        }
    }
}
