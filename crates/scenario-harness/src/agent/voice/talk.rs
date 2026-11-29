//! The plays a voice talks with: a clip said again each time its play ends,
//! for as long as no later play replaces it. Each play started is numbered;
//! a play that ends goes on only while its number is the last one, checked
//! and replaced under one lock, so a later play is never replaced by an
//! earlier one's loop.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use media_harness::player::{Player, Script, Sent, Verb};
use media_harness::{reference_clip, ClipName};
use tokio::task::JoinHandle;

/// The player a voice talks through, and the number of its last play.
pub(super) struct Talk {
    player: Arc<Player>,
    last: Arc<Mutex<u64>>,
}

impl Talk {
    pub(super) fn new(player: Arc<Player>) -> Self {
        Self { player, last: Arc::default() }
    }

    /// From now, play `prefix` to `to`, then say `clip` again and again until
    /// a later play replaces this one; `prefix` alone when `clip` is `None`.
    pub(super) fn say(&self, prefix: Script, to: SocketAddr, clip: Option<ClipName>) {
        let samples = clip.map(reference_clip);
        let first = match &samples {
            Some(samples) => prefix.then(Verb::Say(samples.clone())),
            None => prefix,
        };
        let (number, play) = self.start(first, to);
        if let Some(samples) = samples {
            let (player, last) = (self.player.clone(), self.last.clone());
            tokio::spawn(again(player, last, number, play, samples, to));
        }
    }

    /// From now, send nothing more to `to`.
    pub(super) fn quiet(&self, to: SocketAddr) {
        self.start(Script::new(), to);
    }

    /// Start `script` to `to` as the last play, and its number.
    fn start(&self, script: Script, to: SocketAddr) -> (u64, JoinHandle<Sent>) {
        let mut last = lock(&self.last);
        *last = last.wrapping_add(1);
        (*last, self.player.play(script, to))
    }
}

/// Say `samples` to `to` each time `play` ends, while `number` is the last
/// play's.
async fn again(
    player: Arc<Player>,
    last: Arc<Mutex<u64>>,
    number: u64,
    mut play: JoinHandle<Sent>,
    samples: Vec<i16>,
    to: SocketAddr,
) {
    loop {
        let _ = play.await;
        match replay(&player, &last, number, &samples, to) {
            Some(next) => play = next,
            None => return,
        }
    }
}

/// The next play of `samples` to `to`, unless a later play than `number`
/// started.
fn replay(
    player: &Player,
    last: &Mutex<u64>,
    number: u64,
    samples: &[i16],
    to: SocketAddr,
) -> Option<JoinHandle<Sent>> {
    let last = lock(last);
    (*last == number).then(|| player.play(Script::say(samples.to_vec()), to))
}

fn lock(last: &Mutex<u64>) -> MutexGuard<'_, u64> {
    last.lock().unwrap_or_else(PoisonError::into_inner)
}
