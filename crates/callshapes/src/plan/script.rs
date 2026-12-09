//! The in-dialog sequences a party drives on its current dialog.

use scenario_harness::actor::{Reoffer, Stance};

/// A deliberate in-dialog sequence a party drives on the CURRENT dialog (the
/// caller's through [`Stage::Script`](super::Stage::Script), the callee's through
/// [`Stage::Callee`](super::Stage::Callee)).
#[derive(Debug, Clone, Copy)]
pub enum Script {
    /// `n` sequential delayed-offer re-INVITE renegotiations (each guarded on
    /// the previous one completing; each dwells `reinvite_gap`). Replaces the
    /// gate with `reinvited`.
    Reinvite { n: u32 },
    /// One in-dialog UPDATE (RFC 3311) renegotiation (its 200 completes it —
    /// no ACK). Replaces the gate with `updated`.
    UpdatePostConnect,
    /// EARLY UPDATE (C5, RFC 3311 §5.1): the caller renegotiates media on the
    /// reliable establishment's EARLY dialog — after the PRACK, before the final
    /// 200. REQUIRES a reliable early dialog (`Establishment::Reliable`); the
    /// callee is upgraded to hold its INVITE 200 until the UPDATE is answered.
    /// `validate()` rejects it on any other establishment. Gate unchanged (the
    /// call still confirms via the establishment's `established` gate).
    UpdateEarly,
    /// ONE in-dialog OPTIONS keepalive ping, whose final the reactor observes.
    /// Replaces the gate with `pinged`, so what follows never overtakes a ping
    /// still being resent (RFC 3261 §17.1.2.2).
    KeepaliveOnce,
    /// OPTIONS keepalive pings every `options_cadence` until `options_hold`
    /// elapses (both env knobs). Gate unchanged; the goal cursor advances only
    /// after the hold, so a following teardown is naturally held back.
    KeepaliveLoop,
    /// The party puts the session on hold as `stance` by `by`, then, once
    /// that is answered, resumes it the same way (RFC 3264 §8.4). Replaces
    /// the gate with `resumed`.
    Hold { stance: Stance, by: Reoffer },
    /// The party adds a video stream to the session by `by`, then, once that
    /// is answered, takes it down the same way (RFC 3264 §8.1, §8.2).
    /// Replaces the gate with `video-removed`.
    Video { by: Reoffer },
    /// ONE in-dialog OPTIONS probe whose final the reactor observes: the
    /// peer's own 2xx, echoing the probe's mark
    /// ([`PROBE_HEADER`](scenario_harness::actor::PROBE_HEADER)), or the
    /// sender fails. Replaces the gate with `pinged`.
    Ping,
}
