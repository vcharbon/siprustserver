//! The multiplexer on the simulated network under a paused clock, a raw peer
//! playing the system under test: which call each datagram reaches, what is
//! counted an orphan, and what a call holds and releases; and, on real UDP
//! and the real clock (`runtimes`), a call whose runtime is gone answered
//! for on the runtime that drives the sockets, and the connections such calls share
//! (`shared_connections`).

mod beside;
mod callers;
mod connections;
mod connections_elsewhere;
mod connections_far_end;
mod connections_not_accepted;
mod connections_not_secured;
mod connections_turned_away;
mod dated;
mod gate;
mod keys;
mod lifetime;
mod originated;
mod release;
mod runtimes;
mod shared_connections;
mod stamp;
mod strategies;
mod strays;
mod wire;
