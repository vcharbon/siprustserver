//! Process-wide mux counters + their Prometheus rendering.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use metric_values::OpenRows;
use sip_message::sniff::{cseq_method_token, cseq_value, first_line};

use super::MuxCore;

/// Process-wide mux counters (Prometheus + report).
/// The orphan rows of `loadgen_mux_orphan_total`.
struct OrphanRows(OpenRows);

impl Default for OrphanRows {
    fn default() -> Self {
        Self(OpenRows::new(&crate::catalogue::MUX_ORPHAN))
    }
}

#[derive(Default)]
pub struct MuxStats {
    pub orphan_no_header: AtomicU64,
    pub orphan_unknown_token: AtomicU64,
    pub orphan_stray: AtomicU64,
    /// An initial INVITE on a Call-ID a finished call released within
    /// [`RELEASE_HOLD`](super::RELEASE_HOLD): a late retransmission of a leg of
    /// that call, never routed to the next call on its key.
    pub orphan_released: AtomicU64,
    /// A leg carrying a call's key before that call's caller sent its INVITE.
    pub orphan_early: AtomicU64,
    /// A new INVITE (To without a tag) on a Call-ID a caller owns: the SUT
    /// reused the dialog's Call-ID for a new leg (RFC 3261 §8.1.1.4).
    pub orphan_call_id_reuse: AtomicU64,
    /// Non-2xx finals (retransmissions included) to the INVITE of a dialog an
    /// endpoint opened and its call already released, each answered with its
    /// ACK (RFC 3261 §17.1.1.3) — never an orphan.
    pub late_final_acked: AtomicU64,
    /// 2xx finals to the INVITE of a dialog an endpoint opened and its call
    /// already released, each answered with its ACK, the first with the BYE
    /// ending the dialog (RFC 3261 §13.2.2.4, §15) — never an orphan.
    pub late_answer_ended: AtomicU64,
    /// Finals to a non-INVITE request of a dialog its call already released,
    /// absorbed as its completed client transaction absorbs a retransmitted
    /// final (RFC 3261 §17.1.2.2, Timer K) — never an orphan.
    pub late_final_absorbed: AtomicU64,
    /// Requests the mux answers for a call it no longer runs: a
    /// retransmission on a released dialog, answered again with the final its
    /// agent sent (RFC 3261 §17.2.2), and a CANCEL no agent answers (§9.2).
    /// Never an orphan.
    pub late_answered: AtomicU64,
    pub pending_expired: AtomicU64,
    pub inbox_drop: AtomicU64,
    pub delivered: AtomicU64,
    /// Initial INVITEs whose token matched a claim-mode call but no PENDING
    /// claim accepted them — a scenario/SUT mismatch on a KNOWN call, counted
    /// apart from true orphans (which never correlated at all).
    pub unclaimed: AtomicU64,
    /// Token-slot registrations (draws) rejected because a CONCURRENT call
    /// already owns the token (a number shared under To-user or From-user
    /// correlation). A from-user call makes up to `KEY_DRAWS` draws, so this
    /// counts refused draws, not refused calls.
    pub token_collision: AtomicU64,
    /// Caller INVITEs refused before the wire because, under from-user
    /// correlation, their From URI user is not the call's registered key.
    pub caller_key_mismatch: AtomicU64,
    /// From-user draws refused because the key's previous call ended not ok
    /// within [`RELEASE_HOLD`](super::RELEASE_HOLD). A call makes up to
    /// `KEY_DRAWS` draws, so this counts refused draws, not refused calls.
    pub key_cooling: AtomicU64,
    /// Claims released (call teardown or pending-reap) without ever firing —
    /// an expected inbound leg the SUT never dialed.
    pub claim_unfired: AtomicU64,
    /// Datagrams the per-call loss model deliberately discarded, split by
    /// direction: `out` = never hit the wire (dropped in `send_to`); `in` =
    /// demuxed to the call but discarded before the app read it.
    pub dropped_out: AtomicU64,
    /// Responses past their call's end to a request the simulated network
    /// duplicated or held back ([`super::NetFaults`]): the answerer's server
    /// transaction answering the copy (RFC 3261 §17.2). No orphan.
    pub copy_answered: AtomicU64,
    /// Messages echo peers sent again on a reaction to them.
    pub echoes: AtomicU64,
    /// Echo peers an answerer looped with: a message echoed past the cap
    /// ([`NetFaults::echo_rate`](super::NetFaults)).
    pub echo_overruns: AtomicU64,
    /// The Call-IDs of the first 16 echo overruns, for the report.
    echo_overrun_calls: Mutex<Vec<String>>,
    pub dropped_in: AtomicU64,
    sample_cap: usize,
    samples: Mutex<Vec<String>>,
    /// Per-`(reason, CSeq-method)` orphan breakdown, so an orphan burst is
    /// triageable from `/metrics` alone ("stray BYE: N, stray OPTIONS: M")
    /// without a packet capture. Off the hot path (orphans only), so a
    /// `Mutex<map>` is fine.
    /// Orphans by reason and CSeq method, under the family's cap (the method
    /// token is wire-controlled).
    orphan_by_method: OrphanRows,
    /// The load stream every series names (`main` until set).
    stream: std::sync::OnceLock<String>,
    /// The requests the simulated network duplicated or held back, by
    /// (Call-ID, CSeq number, method), so a response to one is told from a
    /// stray.
    copies: std::sync::Mutex<std::collections::HashSet<(String, u32, String)>>,
    /// What every orphan is handed to as it is counted
    /// ([`MuxCore::on_orphan`](super::MuxCore::on_orphan)).
    observer: std::sync::OnceLock<OrphanObserver>,
}

/// An orphan's observer: its reason's label and its datagram.
type OrphanObserver = Box<dyn Fn(&str, &[u8]) + Send + Sync>;

impl MuxStats {
    pub(super) fn new(sample_cap: usize) -> Self {
        Self { sample_cap, ..Default::default() }
    }

    /// Note a datagram of identity `id` the simulated network delivers a copy
    /// of, or late: a request, or a response by its request's method.
    pub(super) fn note_copy(&self, id: &sip_message::sniff::Identity<'_>) {
        if let (Some(cid), Some(cseq), Some(method)) =
            (id.call_id, id.cseq, id.method.or(id.cseq_method))
        {
            let mut copies = self.copies.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            copies.insert((cid.to_string(), cseq, method.to_string()));
        }
    }

    /// Whether `id` answers a datagram [`note_copy`](Self::note_copy) noted:
    /// a response to a request, or the ACK of an INVITE's final; or is a
    /// final to an INVITE whose ACK it noted, which the UAS re-sends until
    /// the late ACK arrives (RFC 3261 §17.2.1, §13.3.1.4).
    pub(super) fn answers_a_copy(&self, id: &sip_message::sniff::Identity<'_>) -> bool {
        let method = match (id.status, id.method) {
            (Some(_), _) => id.cseq_method,
            (None, Some("ACK")) => Some("INVITE"),
            _ => None,
        };
        let (Some(cid), Some(cseq), Some(method)) = (id.call_id, id.cseq, method) else {
            return false;
        };
        let copies = self.copies.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let noted = |m: &str| copies.contains(&(cid.to_string(), cseq, m.to_string()));
        noted(method) || (id.status.is_some() && method == "INVITE" && noted("ACK"))
    }

    /// Count an echo peer the answerer looped with on Call-ID `call_id`.
    pub(super) fn note_echo_overrun(&self, call_id: Option<&str>) {
        self.echo_overruns.fetch_add(1, Ordering::Relaxed);
        let mut calls = self.echo_overrun_calls.lock().unwrap_or_else(|e| e.into_inner());
        if calls.len() < 16 {
            calls.push(call_id.unwrap_or("?").to_string());
        }
    }

    /// The Call-IDs of the first echo overruns.
    pub fn echo_overrun_calls(&self) -> Vec<String> {
        self.echo_overrun_calls.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The load stream every series names.
    pub fn stream(&self) -> &str {
        self.stream.get().map_or(crate::catalogue::DEFAULT_STREAM, String::as_str)
    }

    /// Name the load stream every series carries, once.
    pub(super) fn set_stream(&self, stream: &str) {
        let _ = self.stream.set(stream.to_string());
    }

    /// Hand `raw`, an arrival the hold-back of a released call answered or
    /// absorbed, to the orphan observer under `label`; counts nothing.
    pub(super) fn held_back(&self, label: &str, raw: &[u8]) {
        if let Some(observer) = self.observer.get() {
            observer(label, raw);
        }
    }

    pub(super) fn orphan(&self, reason: OrphanReason, raw: &[u8]) {
        match reason {
            OrphanReason::NoHeader => self.orphan_no_header.fetch_add(1, Ordering::Relaxed),
            OrphanReason::UnknownToken | OrphanReason::NoRoute => {
                self.orphan_unknown_token.fetch_add(1, Ordering::Relaxed)
            }
            OrphanReason::Stray => self.orphan_stray.fetch_add(1, Ordering::Relaxed),
            OrphanReason::Released => self.orphan_released.fetch_add(1, Ordering::Relaxed),
            OrphanReason::Early => self.orphan_early.fetch_add(1, Ordering::Relaxed),
            OrphanReason::CallIdReuse => self.orphan_call_id_reuse.fetch_add(1, Ordering::Relaxed),
        };
        if let Some(observer) = self.observer.get() {
            observer(reason.label(), raw);
        }
        let method = cseq_method_token(raw).unwrap_or_else(|| "none".to_string());
        self.orphan_by_method.0.add(&[self.stream(), reason.label(), &method], 1);
        let mut g = self.samples.lock().unwrap();
        if g.len() < self.sample_cap {
            // Lead the sample with the CSeq (method + number) so a sampled orphan is
            // self-describing for troubleshooting, then the request/response line.
            g.push(format!("[{}] {} | {}", reason.label(), cseq_value(raw), first_line(raw)));
        }
    }

    /// Hand every orphan from now on to `observer`; `false` when one already
    /// observes them.
    pub(super) fn observe_orphans(&self, observer: OrphanObserver) -> bool {
        self.observer.set(observer).is_ok()
    }

    /// An initial INVITE on a KNOWN (claim-mode) call that no pending claim
    /// accepted: counted apart from orphans, sampled on the same surface.
    pub(super) fn unclaimed(&self, raw: &[u8]) {
        self.unclaimed.fetch_add(1, Ordering::Relaxed);
        let mut g = self.samples.lock().unwrap();
        if g.len() < self.sample_cap {
            g.push(format!("[unclaimed] {} | {}", cseq_value(raw), first_line(raw)));
        }
    }

    /// Every orphan, whatever its reason.
    pub fn orphans_total(&self) -> u64 {
        [
            &self.orphan_no_header,
            &self.orphan_unknown_token,
            &self.orphan_stray,
            &self.orphan_released,
            &self.orphan_early,
            &self.orphan_call_id_reuse,
        ]
        .iter()
        .map(|c| c.load(Ordering::Relaxed))
        .sum()
    }

    /// Bounded orphan samples (the "notify" surface).
    pub fn samples(&self) -> Vec<String> {
        self.samples.lock().unwrap().clone()
    }
}

#[derive(Clone, Copy)]
pub(crate) enum OrphanReason {
    /// An initial INVITE we cannot correlate (no token) — the concerning case.
    NoHeader,
    /// A token present but matching no pending call.
    UnknownToken,
    /// A token matched a call, but its scenario-owned picker chose a label no
    /// registered receiver carries (a scenario routing bug).
    NoRoute,
    /// An unknown Call-ID that is not an initial INVITE (a late straggler),
    /// nor a CANCEL (the mux answers that one).
    Stray,
    /// An INVITE on a Call-ID a finished call released (see `orphan_released`).
    Released,
    /// A leg before its call's caller sent its INVITE (see `orphan_early`).
    Early,
    /// A new INVITE on a caller-owned Call-ID (see `orphan_call_id_reuse`).
    CallIdReuse,
}

impl OrphanReason {
    /// Every reason, in declaration order.
    pub(crate) const ALL: [OrphanReason; 7] = [
        OrphanReason::NoHeader,
        OrphanReason::UnknownToken,
        OrphanReason::NoRoute,
        OrphanReason::Stray,
        OrphanReason::Released,
        OrphanReason::Early,
        OrphanReason::CallIdReuse,
    ];

    pub(crate) const fn label(self) -> &'static str {
        match self {
            OrphanReason::NoHeader => "no_header",
            OrphanReason::UnknownToken => "unknown_token",
            OrphanReason::NoRoute => "no_route",
            OrphanReason::Stray => "stray",
            OrphanReason::Released => "released",
            OrphanReason::Early => "early",
            OrphanReason::CallIdReuse => "call_id_reuse",
        }
    }
}

impl MuxCore {
    /// Render the mux Prometheus series.
    pub fn render_prometheus(&self) -> String {
        use crate::catalogue as c;
        let s = self.stats();
        let mut out = String::new();
        let load = |a: &AtomicU64| a.load(Ordering::Relaxed);
        // Orphans are labelled by reason AND CSeq method (`sum by(reason)` still
        // aggregates to the per-reason total for existing queries).
        s.orphan_by_method.0.render(&mut out);
        let st = s.stream();
        let one = |out: &mut String, family: &metric_catalogue::Family, n: u64| {
            family.render_rows(out, [([st], n)]);
        };
        one(&mut out, &c::MUX_REGISTRY_SIZE, self.registry_size() as u64);
        one(&mut out, &c::MUX_PENDING_EXPIRED, load(&s.pending_expired));
        one(&mut out, &c::MUX_UNCLAIMED, load(&s.unclaimed));
        one(&mut out, &c::MUX_TOKEN_COLLISION, load(&s.token_collision));
        one(&mut out, &c::MUX_CALLER_KEY_MISMATCH, load(&s.caller_key_mismatch));
        one(&mut out, &c::MUX_KEY_COOLING, load(&s.key_cooling));
        one(&mut out, &c::MUX_CLAIM_UNFIRED, load(&s.claim_unfired));
        one(&mut out, &c::MUX_LATE_ANSWERED, load(&s.late_answered));
        one(&mut out, &c::MUX_INBOX_DROP, load(&s.inbox_drop));
        one(&mut out, &c::MUX_DELIVERED, load(&s.delivered));
        let drops = [([st, "out"], load(&s.dropped_out)), ([st, "in"], load(&s.dropped_in))];
        c::DROP.render_rows(&mut out, drops);
        out
    }
}

#[cfg(test)]
#[path = "stats_tests.rs"]
mod tests;
