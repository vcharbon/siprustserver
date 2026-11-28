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

    /// Assert that each player watched refused the sends declared, and
    /// watch none any more.
    pub fn check(&self) {
        let watched = std::mem::take(&mut *self.watched());
        let wrong: Vec<String> = watched
            .iter()
            .filter(|w| w.errors.count() != w.declared)
            .map(|w| format!("{} refused {}, declared {}", w.name, w.errors.count(), w.declared))
            .collect();
        assert!(wrong.is_empty(), "refused sends: {}", wrong.join("; "));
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
