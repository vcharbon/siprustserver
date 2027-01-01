//! The relay on the recorded simulated fabric of a `scenario_harness::Harness`,
//! on the paused clock: forwarding judged by the audio that arrives, RTCP on
//! the odd ports, strict source, a refused far address, a reused pair, a
//! refused bind, inactivity at its deadline, release, what the layer audit
//! says of media, and the media records and streams of the run's report, a
//! player's reports and telephone event among them; and, on the plain fabric,
//! what one session may cost the others: nothing, flooded or panicked, the
//! drops counted and the notices bounded, one owner or several; and, on real
//! UDP, what the fabric cannot show of a socket. The cost of media on the
//! fabric is the `cost` bench.

mod accounting;
mod allocate;
mod audio;
mod audit;
mod backlog;
mod by_hand;
mod endless;
mod expire;
mod inactivity;
mod isolation;
mod left_to_send;
mod notices;
mod orders;
mod owners;
mod panicked;
mod panicked_port;
mod plain;
mod port_failures;
mod port_room;
mod port_task;
mod real_overload;
mod real_udp;
mod recorded_media;
mod recorded_reports;
mod refused_far;
mod release;
mod reuse;
mod rtcp;
mod scene;
mod strict_source;
mod turns;
