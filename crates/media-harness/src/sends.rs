//! The refused sends of a scene's players, checked at its teardown: a media
//! test accepts no refused send but those it declares, as a scene that
//! injects a send fault does.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;

use rtp_player::{Player, SendErrors};

/// The players a scene watches, each by name with the refused sends it
/// declares, none by default. [`check`](Self::check) asserts each player
/// refused exactly those; a ledger dropped unchecked checks itself, unless
/// its thread is already panicking.
#[derive(Debug, Default)]
pub struct SendLedger {
    watched: Mutex<Vec<Watched>>,
}

/// A player that refused other than the sends declared: its name, the
/// sends it refused and those declared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub name: String,
    pub refused: u64,
    pub declared: u64,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} refused {}, declared {}", self.name, self.refused, self.declared)
    }
}

#[derive(Debug)]
struct Watched {
    name: String,
    errors: SendErrors,
    declared: u64,
}

impl SendLedger {
    /// Watch the refused sends of `player`, named `name`.
    pub fn watch(&self, name: &str, player: &Player) {
        let errors = player.send_errors();
        self.watched().push(Watched { name: name.to_string(), errors, declared: 0 });
    }

    /// Declare that the player watched as `name` refuses `count` sends by
    /// the check.
    pub fn declare_refused(&self, name: &str, count: u64) {
        let mut watched = self.watched();
        let Some(entry) = watched.iter_mut().find(|w| w.name == name) else {
            panic!("no player is watched as {name}");
        };
        entry.declared = count;
    }

    /// Whether a player is watched as `name`.
    pub fn watches(&self, name: &str) -> bool {
        self.watched().iter().any(|w| w.name == name)
    }

    /// Assert that each player watched refused the sends declared, and
    /// watch none any more.
    pub fn check(&self) {
        let wrong: Vec<String> = self.take().into_iter().map(|w| w.to_string()).collect();
        assert!(wrong.is_empty(), "refused sends: {}", wrong.join("; "));
    }

    /// Each player watched that refused other than the sends declared, and
    /// watch none any more.
    pub fn take(&self) -> Vec<Refused> {
        let watched = std::mem::take(&mut *self.watched());
        watched
            .into_iter()
            .filter(|w| w.errors.count() != w.declared)
            .map(|w| Refused { name: w.name, refused: w.errors.count(), declared: w.declared })
            .collect()
    }

    fn watched(&self) -> MutexGuard<'_, Vec<Watched>> {
        self.watched.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for SendLedger {
    fn drop(&mut self) {
        if !thread::panicking() {
            self.check();
        }
    }
}
