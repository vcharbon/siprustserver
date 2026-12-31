//! The session timers the stack runs on its own account (RFC 4028, ADR-0094).

mod another_route;
mod by_reinvite;
mod connections;
mod crossing;
mod crossing_by_reinvite;
mod expiry;
mod extremes;
mod hostile;
mod negotiation;
mod probes;
mod refresh;
mod refresh_answers;
mod refresh_unanswered;
mod refusals;
mod second_invite;
mod second_invite_refused;
mod third_party;
mod timed;
mod unstated;
