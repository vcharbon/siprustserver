//! The multiplexer on the simulated network under a paused clock, a raw peer
//! playing the system under test: which call each datagram reaches, what is
//! counted an orphan, and what a call holds and releases.

mod callers;
mod gate;
mod keys;
mod lifetime;
mod originated;
mod release;
mod stamp;
mod strategies;
mod wire;
