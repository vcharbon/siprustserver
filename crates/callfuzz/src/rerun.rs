//! One call of a load generator's run placed again, from the run's directory:
//! the run's own command with the call's seed ([`Recorded`]), judged as any
//! run is ([`replay()`]), or again and again with less and less of its draw
//! and of its shape, then a plain call in its place ([`minimise()`]). Each run
//! of it writes a directory of its own under the run's. The program that
//! placed the run places the call again ([`Recorded::program`]). The system
//! under test is the caller's to have running, at the address the command
//! names, but where that program hosts it; nothing here starts, stops or reads
//! one.

mod command;
mod control;
mod minimise;
mod place;
mod program;
mod reduce;
mod replay;
mod shape;
mod shared;
mod wire;

pub use command::Recorded;
pub use minimise::minimise;
pub use place::Generator;
pub use program::GENERATOR;
pub use replay::{replay, Options};

/// Why a call was not placed again, or placed for nothing: the run states no
/// such call, or no command, or nobody answered; or a file did not read or
/// write, or the generator did not run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    Nothing(String),
    Io(String),
}

/// Where a verb tells its lines, each as it is known.
pub type Say<'a> = dyn FnMut(String) + 'a;

#[cfg(test)]
mod tests;
