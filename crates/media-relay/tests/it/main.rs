//! The relay on the recorded simulated fabric of a `scenario_harness::Harness`,
//! on the paused clock: forwarding judged by the audio that arrives, RTCP on
//! the odd ports, strict source, a refused far address, a reused pair, a
//! refused bind, inactivity at its deadline, release, what the layer audit
//! says of media, and the media records and streams of the run's report, a
//! player's reports and telephone event among them; and, on the plain fabric,
//! what one session may cost the others: nothing, flooded or panicked, the
//! drops counted and the notices bounded, one owner or several, each of it in
//! the clear and secured; the keys a side is granted, and their renewal; and, on real
//! UDP, what the fabric cannot show of a socket. The cost of media on the
//! fabric is the `cost` bench.

mod accounting;
mod allocate;
mod audio;
mod audit;
mod backlog;
mod by_hand;
mod door;
mod endless;
mod expire;
mod figures;
mod granted;
mod held_reports;
mod held_speech;
mod inactivity;
mod interfaces;
mod isolation;
mod keyring;
mod left_to_send;
mod moved_deadline;
mod notice_waits;
mod notices;
mod orders;
mod own_keys;
mod owners;
mod panicked;
mod panicked_port;
mod plain;
mod port_failures;
mod port_room;
mod port_room_sides;
mod port_task;
mod real_overload;
mod real_udp;
mod recorded_media;
mod recorded_reports;
mod refused_far;
mod release;
mod renewed;
mod reuse;
mod rtcp;
mod scene;
mod secured;
mod srtp_sockets;
mod strict_source;
mod turns;
