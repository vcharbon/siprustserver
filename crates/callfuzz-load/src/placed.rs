//! The place each call of a shape takes in its run, by its token.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

/// The calls placed so far.
#[derive(Debug, Default)]
pub struct Placed(Mutex<Waiting>);

#[derive(Debug, Default)]
struct Waiting {
    count: u64,
    /// The place of each call asked for and not built yet, by its token.
    places: HashMap<String, u64>,
}

impl Placed {
    /// The place of the call `token`, from 0: the run's next the first time it
    /// is asked for, left once `built`.
    pub fn of(&self, token: &str, built: bool) -> u64 {
        let mut waiting = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let nth = waiting.places.remove(token).unwrap_or_else(|| {
            waiting.count += 1;
            waiting.count - 1
        });
        if !built {
            waiting.places.insert(token.to_owned(), nth);
        }
        nth
    }
}
