//! The relay's rules, one module per rule, over the public API alone.
//! Addresses are RFC 5737's; time is a `Duration` since the relay's origin.

mod closed_side;
mod config;
mod direction;
mod far_change;
mod forwarding;
mod inactivity;
mod index_property;
mod interfaces;
mod learned;
mod learning_property;
mod learning_window;
mod numbering_model;
mod ports;
mod refused_far;
mod relay;
mod relay_lane;
mod release;
mod reported;
mod reused_pair;
mod rtcp;
mod secured;
mod source;
mod statistics;
mod statistics_of_sources;
mod statistics_property;
mod statistics_taken_back;
mod support;
mod unusable_address;
