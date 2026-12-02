//! The port against a scripted relay on the simulated fabric, paused clock:
//! each request the port sends, read off the wire, and each answer it makes
//! of the reply the script gives.

mod hostile;
mod openings;
mod relay;
mod retries;
mod scenarios;
