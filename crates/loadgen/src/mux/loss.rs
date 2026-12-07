//! Per-call loss injection, composed of two deliberately separate pieces:
//! - **random loss** — a fabric property, so its model is the network layer's
//!   [`sip_net_testkit::RandomLoss`]; this module only holds a per-endpoint instance.
//! - **targeted loss** ([`TargetedDrop`]) — a deterministic, message-precise
//!   drop for reproducing a specific lost-message scenario. Pure test
//!   machinery, so it lives here in the loadgen, NOT in the network layer.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use sip_message::sniff::Identity;
use sip_net_testkit::RandomLoss;

/// Which direction a [`TargetedDrop`] fires on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropDir {
    /// Discard on the INBOUND path — a datagram this call's endpoint receives
    /// (models a network loss just before the app reads it). Recovery then
    /// depends on the SENDER re-emitting (e.g. the SUT retransmitting its own
    /// request — which this in-process SUT does NOT do for a fire-and-forget
    /// NOTIFY, making that an UNRECOVERABLE loss → the settle give-up path).
    Inbound,
    /// Discard on the OUTBOUND path — a datagram this call's endpoint sends,
    /// before it hits the wire. When the sending endpoint runs the loadgen
    /// retransmit engine (`--auto-retransmit`), its Timer A/E re-sends the
    /// request, so a one-shot outbound drop is RECOVERED by the harness itself.
    Outbound,
}

/// A deterministic, targeted drop for one call: discard the `nth` DISTINCT (by
/// CSeq number) **request** whose CSeq method is `method` (with `response`,
/// the final response to it instead), on the `dir` path.
/// `permanent: false` drops only its FIRST occurrence — a re-emission gets
/// through, proving loss RECOVERY; `permanent: true` drops every occurrence
/// including re-emissions — proving the bounded give-up path (the actor settle
/// barrier's `Fail`, naming the open obligation). Applied above the retransmit
/// engine, exactly like the random rate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TargetedDrop {
    /// The CSeq method to match (e.g. `"NOTIFY"`, `"BYE"`).
    pub method: &'static str,
    /// Match the final responses (status 200 and above) whose CSeq method is
    /// `method`, not the requests.
    pub response: bool,
    /// With `response`, match the provisionals above 100 instead of the
    /// finals.
    pub provisional: bool,
    /// Which distinct occurrence (1-based, by CSeq number, in arrival order).
    pub nth: u32,
    /// Drop every occurrence (incl. re-emissions) instead of just the first.
    pub permanent: bool,
    /// Which direction to fire on (see [`DropDir`]).
    pub dir: DropDir,
    /// Restrict the drop to ONE callee leg's endpoint (its declared routing
    /// label, e.g. `"bob"`). `None` arms the matcher on EVERY endpoint of the
    /// call — note the arrival counters are PER ENDPOINT, so a multi-leg shape
    /// then drops the nth match on each leg independently. Target the leg when
    /// the repro needs exactly one victim.
    pub leg: Option<&'static str>,
}

impl TargetedDrop {
    /// The first copy of the `nth` distinct `method` request on `dir`, on
    /// every endpoint of the call.
    pub const fn request(method: &'static str, nth: u32, dir: DropDir) -> Self {
        Self { method, response: false, provisional: false, nth, permanent: false, dir, leg: None }
    }

    /// The first copy of the final response to the `nth` distinct `method`
    /// request on `dir`, on every endpoint of the call.
    pub const fn final_response(method: &'static str, nth: u32, dir: DropDir) -> Self {
        Self { response: true, ..Self::request(method, nth, dir) }
    }

    /// The first provisional above 100 to the `nth` distinct `method` request
    /// on `dir`, on every endpoint of the call.
    pub const fn provisional(method: &'static str, nth: u32, dir: DropDir) -> Self {
        Self { provisional: true, ..Self::final_response(method, nth, dir) }
    }

    /// Every copy, re-emissions included.
    pub const fn permanent(self) -> Self {
        Self { permanent: true, ..self }
    }

    /// On the endpoint of the callee leg `leg` only.
    pub const fn on_leg(self, leg: &'static str) -> Self {
        Self { leg: Some(leg), ..self }
    }

    /// The drop `spec` states, `<request|final|provisional>:<METHOD>:<nth>:<in|out>`
    /// then optional `:leg=<role>` and `:permanent` (`final:INFO:1:out:leg=mrf`: the
    /// first copy of the final the `mrf` leg sends to its first INFO). The strings
    /// a command line states live as long as the run.
    pub fn parse(spec: &str) -> Result<Self, String> {
        let bad = || {
            format!("{spec:?} is not <request|final|provisional>:<METHOD>:<nth>:<in|out>[:leg=<role>][:permanent]")
        };
        let fields: Vec<&str> = spec.split(':').collect();
        let [kind, method, nth, dir, rest @ ..] = fields.as_slice() else { return Err(bad()) };
        let leak = |s: &str| -> &'static str { Box::leak(s.to_string().into_boxed_str()) };
        let nth = nth.parse().ok().filter(|n| *n > 0).ok_or_else(bad)?;
        let dir = match *dir {
            "in" => DropDir::Inbound,
            "out" => DropDir::Outbound,
            _ => return Err(bad()),
        };
        let method = leak(&method.to_ascii_uppercase());
        let mut drop = match *kind {
            "request" => Self::request(method, nth, dir),
            "final" => Self::final_response(method, nth, dir),
            "provisional" => Self::provisional(method, nth, dir),
            _ => return Err(bad()),
        };
        for field in rest {
            drop = match (*field, field.strip_prefix("leg=")) {
                ("permanent", _) => drop.permanent(),
                (_, Some(leg)) if !leg.is_empty() => drop.on_leg(leak(leg)),
                _ => return Err(bad()),
            };
        }
        Ok(drop)
    }
}

/// The targeted drop's arrival bookkeeping (per endpoint, like the loss RNG).
#[derive(Default)]
struct TargetState {
    /// Distinct CSeq numbers of matching requests, in first-arrival order.
    seen: Vec<u32>,
    /// The CSeq of the nth distinct match, once identified.
    target_cseq: Option<u32>,
    /// Whether the one-shot (non-permanent) drop already fired.
    fired: bool,
}

/// What the simulated network does to a datagram past losing it (RFC 3261
/// §18: UDP may duplicate and reorder): each sent datagram is, with
/// `dup_rate`, sent again within `late_max`, and each sent response or ACK,
/// with `late_rate`, held back up to `late_max` so later datagrams overtake
/// it. With `echo_rate`, an endpoint is an echo peer, which sends its message
/// again on every reaction to it. With `exchange_faults_max` above 0, the
/// random loss and the hold together fault at most that many copies of one
/// exchange (a request and its responses), so an exchange completes within
/// its first re-sends (T1, then 3·T1 at a cap of 2), never lost.
/// Off by default.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct NetFaults {
    pub dup_rate: f64,
    pub late_rate: f64,
    pub late_max: Duration,
    pub echo_rate: f64,
    pub exchange_faults_max: u8,
}

/// The copies of each exchange the random loss dropped or the hold delayed at
/// one endpoint, held under `max`. An exchange is a transaction's request and
/// every response to it (RFC 3261 §17.1.3, §17.2.3: Call-ID, CSeq, Via
/// branch), its retransmissions included; a CANCEL is an exchange of its own.
/// An INVITE's 2xx and the ACK it draws are one exchange per dialog, since
/// the 2xx is re-sent until its ACK arrives (§13.3.1.4).
struct ExchangeFaults {
    max: u8,
    faulted: Mutex<HashMap<ExchangeKey, u8>>,
}

#[derive(Hash, PartialEq, Eq)]
struct ExchangeKey {
    call_id: Option<String>,
    cseq: Option<u32>,
    cseq_method: Option<String>,
    branch: Option<String>,
    /// The To tag of a 2xx to an INVITE or an ACK: the dialog its handshake
    /// is on.
    handshake: Option<String>,
}

impl ExchangeKey {
    fn of(id: &Identity<'_>) -> Self {
        let own = |s: Option<&str>| s.map(str::to_string);
        let two_xx =
            id.cseq_method == Some("INVITE") && id.status.is_some_and(|s| (200..300).contains(&s));
        if two_xx || id.method == Some("ACK") {
            return ExchangeKey {
                call_id: own(id.call_id),
                cseq: id.cseq,
                cseq_method: Some("INVITE".to_string()),
                branch: None,
                handshake: Some(id.to_tag.unwrap_or_default().to_string()),
            };
        }
        ExchangeKey {
            call_id: own(id.call_id),
            cseq: id.cseq,
            cseq_method: own(id.cseq_method),
            branch: own(id.branch),
            handshake: None,
        }
    }
}

impl ExchangeFaults {
    /// Whether one more copy of the exchange `id` belongs to may be faulted;
    /// counts it if so.
    fn admits(&self, id: &Identity<'_>) -> bool {
        let mut faulted = self.faulted.lock().unwrap();
        let n = faulted.entry(ExchangeKey::of(id)).or_default();
        let admitted = *n < self.max;
        if admitted {
            *n += 1;
        }
        admitted
    }
}

/// The per-endpoint draws of [`NetFaults`], from their own generator.
struct FaultDraws {
    faults: NetFaults,
    dup: RandomLoss,
    late: RandomLoss,
    echo: RandomLoss,
    span: AtomicU64,
}

impl FaultDraws {
    fn new(faults: NetFaults, seed: u64) -> Self {
        let salt = |k: u64| (seed ^ k.wrapping_mul(0x9E37_79B9_7F4A_7C15)) | 1;
        Self {
            faults,
            dup: RandomLoss::new(faults.dup_rate, salt(1)),
            late: RandomLoss::new(faults.late_rate, salt(2)),
            echo: RandomLoss::new(faults.echo_rate, salt(4)),
            span: AtomicU64::new(salt(3)),
        }
    }

    /// A delay in `[1 ms, late_max]`.
    fn delay(&self) -> Duration {
        let mut x = self.span.load(Ordering::Relaxed);
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.span.store(x, Ordering::Relaxed);
        let max = u64::try_from(self.faults.late_max.as_millis()).unwrap_or(u64::MAX).max(1);
        Duration::from_millis(1 + x % max)
    }
}

/// One call endpoint's loss verdicts: the network-layer random model (applied
/// on `send_to` and on inbound route, each datagram independent with
/// probability `rate` — default 1/1000 when enabled, so P(3 consecutive
/// drops)=1e-9) plus the optional deterministic [`TargetedDrop`].
pub(super) struct DropModel {
    random: RandomLoss,
    targeted: Option<(TargetedDrop, Mutex<TargetState>)>,
    faults: Option<FaultDraws>,
    capped: Option<ExchangeFaults>,
}

impl DropModel {
    pub(super) fn new(rate: f64, seed: u64, targeted: Option<TargetedDrop>) -> Self {
        Self {
            random: RandomLoss::new(rate, seed),
            targeted: targeted.map(|t| (t, Mutex::new(TargetState::default()))),
            faults: None,
            capped: None,
        }
    }

    /// The same model, sent datagrams also duplicated and held back as
    /// `faults` states, drawn from `seed`, its loss and hold capped per
    /// exchange when `faults` caps them.
    pub(super) fn with_faults(mut self, faults: NetFaults, seed: u64) -> Self {
        if faults != NetFaults::default() {
            self.faults = Some(FaultDraws::new(faults, seed));
        }
        if faults.exchange_faults_max > 0 {
            let faulted = Mutex::new(HashMap::new());
            self.capped = Some(ExchangeFaults { max: faults.exchange_faults_max, faulted });
        }
        self
    }

    /// When a second copy of the datagram being sent goes out, if one does.
    pub(super) fn copy_after(&self) -> Option<Duration> {
        let f = self.faults.as_ref()?;
        f.dup.drops().then(|| f.delay())
    }

    /// Whether this endpoint is an echo peer, drawn once at its bind, and the
    /// pace of its echoes.
    pub(super) fn echo_pace(&self) -> Option<Duration> {
        let f = self.faults.as_ref()?;
        let paces = super::retransmit::ECHO_PACES;
        f.echo.drops().then(|| paces[usize::from(f.delay().as_millis() % 2 == 1)])
    }

    /// How long the `holdable` datagram of identity `id` being sent is held
    /// back, if it is: its draw, unless the cap already holds its exchange's
    /// faulted copies.
    pub(super) fn held_for(&self, id: &Identity<'_>, holdable: bool) -> Option<Duration> {
        let f = self.faults.as_ref()?;
        let drawn = f.late.drops();
        let admitted = || self.capped.as_ref().is_none_or(|c| c.admits(id));
        (drawn && holdable && admitted()).then(|| f.delay())
    }

    /// Whether the random model drops this copy of the message `id` names:
    /// its draw, unless the cap already holds its exchange's faulted copies.
    /// `false` (no RNG advance) when disabled.
    pub(super) fn drops(&self, id: &Identity<'_>) -> bool {
        self.random.drops() && self.capped.as_ref().is_none_or(|c| c.admits(id))
    }

    /// Inbound-path drop verdict: the probabilistic model, plus the targeted
    /// matcher when it fires on the inbound direction.
    pub(super) fn drops_inbound(&self, id: &Identity<'_>) -> bool {
        self.drops(id) || self.targeted_hit(id, DropDir::Inbound)
    }

    /// Whether the targeted matcher fires on the datagram of identity `id` in
    /// direction `dir`.
    pub(super) fn targeted_hit(&self, id: &Identity<'_>, dir: DropDir) -> bool {
        let Some((td, state)) = &self.targeted else { return false };
        let response = id.status.is_some();
        if td.dir != dir || response != td.response || id.cseq_method != Some(td.method) {
            return false;
        }
        let wanted = if td.provisional { 101..200 } else { 200..u16::MAX };
        if td.response && !id.status.is_some_and(|s| wanted.contains(&s)) {
            return false;
        }
        let Some(cseq) = id.cseq else { return false };
        let mut st = state.lock().unwrap();
        if st.target_cseq.is_none() && !st.seen.contains(&cseq) {
            st.seen.push(cseq);
            if st.seen.len() as u32 == td.nth {
                st.target_cseq = Some(cseq);
            }
        }
        if st.target_cseq != Some(cseq) {
            return false;
        }
        if td.permanent {
            return true;
        }
        if st.fired {
            return false;
        }
        st.fired = true;
        true
    }
}

#[cfg(test)]
#[path = "loss_tests.rs"]
mod tests;
