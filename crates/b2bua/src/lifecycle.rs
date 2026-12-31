//! The b2bua's aggregated lifecycle-log vocabulary (ADR-0026 §1).
//!
//! Every per-call event class the worker can emit in a burst — a takeover
//! storm, a keepalive-timeout wave, a backend outage — is recorded into a
//! [`WaveSet`] built here, so the log carries a rising edge, a ~5 s summary and
//! a falling-edge total per episode instead of one line per call. The
//! constructors below own the field shape of each class; the aggregation rules
//! themselves live in `observe`.
//!
//! State transitions and rare events do NOT belong here — they are individual
//! `info!` lines at their own site.

use std::sync::Arc;

use observe::{WaveReport, WaveSet};

/// Acting-backup takeover, keyed by the dead peer whose partition we are
/// serving: `hydrated` (calls loaded off the replica), `resolved` (in-dialog
/// requests re-keyed through the replica index), `self_released` (takeover
/// copies shed once their transactions cleared), `stood_down` (copies a
/// returning primary stood down) and `refused_terminated` (a released
/// copy's `Terminated` replica refused, the datagram falling to the orphan
/// path) fold into ONE episode per peer.
pub fn takeover_waves() -> Arc<WaveSet> {
    WaveSet::new(|peer: &str, r: &WaveReport| {
        tracing::info!(
            node = observe::node(),
            peer,
            edge = %r.edge,
            elapsed_ms = r.elapsed_ms,
            totals = %r.tally,
            "acting-backup takeover"
        );
    })
}

/// Keepalive probes timed out, keyed by the failed leg's egress hop. A wave
/// here is a peer or a network path going away, not one call dying.
pub fn keepalive_timeout_waves() -> Arc<WaveSet> {
    WaveSet::new(|hop: &str, r: &WaveReport| {
        tracing::info!(
            node = observe::node(),
            peer = hop,
            edge = %r.edge,
            elapsed_ms = r.elapsed_ms,
            totals = %r.tally,
            "keepalive-timeout wave"
        );
    })
}

/// Copies of one call meeting (ADR-0055 §7), keyed by the call's other
/// owner: a node coming back or a heal meets every call it shares in one
/// burst. Counted by outcome — `held` (this copy stands), `incoming` (the
/// other copy is taken), `diverged` (the call ends cleanly).
pub fn meeting_waves() -> Arc<WaveSet> {
    WaveSet::new(|peer: &str, r: &WaveReport| {
        tracing::info!(
            node = observe::node(),
            peer,
            edge = %r.edge,
            elapsed_ms = r.elapsed_ms,
            totals = %r.tally,
            "copies met"
        );
    })
}

/// A backend degradation episode — decision-engine deadline breaches, limiter
/// fail-open — keyed by the target the calls were headed for. `backend` names
/// which dependency; the episode ends once successes have run for the idle
/// window, so a backend answering intermittently stays one episode.
pub fn backend_waves(backend: &'static str) -> Arc<WaveSet> {
    WaveSet::new(move |target: &str, r: &WaveReport| {
        tracing::info!(
            node = observe::node(),
            backend,
            target,
            edge = %r.edge,
            elapsed_ms = r.elapsed_ms,
            totals = %r.tally,
            "backend degraded"
        );
    })
}

/// The latest outbound message an unsent episode holds: its call, its label,
/// why it could not leave and, for a request, its Request-URI.
#[derive(Debug, Clone)]
pub struct Unsent {
    pub call_ref: String,
    pub label: String,
    /// `unaddressable` (no IP-literal next hop) or `too_long` (past the
    /// largest UDP payload).
    pub reason: &'static str,
    pub request_uri: Option<String>,
}

/// The latest call a cap's trip wave names (ADR-0057 §7).
#[derive(Clone, Debug)]
pub struct CapTrip {
    pub call_ref: String,
    pub kind: b2bua_sdk::config::CapKind,
}

/// Turns that crossed a per-call cap (ADR-0057 §7), keyed by the cap and
/// counted as `trips`: a decision service that trips every call prints one
/// episode, naming its latest call, not a line per call. A defect cap's
/// episode logs at warn, a peer cap's at info.
pub fn cap_trip_waves() -> Arc<WaveSet<CapTrip>> {
    WaveSet::with_payload(|cap: &str, r: &WaveReport, t: &CapTrip| {
        const TRIPPED: &str = "per-call cap tripped";
        let (call_ref, kind) = (&t.call_ref, t.kind.label());
        match t.kind {
            b2bua_sdk::config::CapKind::Defect => tracing::warn!(
                node = observe::node(),
                cap,
                kind,
                %call_ref,
                edge = %r.edge,
                elapsed_ms = r.elapsed_ms,
                totals = %r.tally,
                "{TRIPPED}"
            ),
            b2bua_sdk::config::CapKind::Peer => tracing::info!(
                node = observe::node(),
                cap,
                kind,
                %call_ref,
                edge = %r.edge,
                elapsed_ms = r.elapsed_ms,
                totals = %r.tally,
                "{TRIPPED}"
            ),
        }
    })
}

/// Outbound messages that could not leave (`router::cannot_leave`), keyed by
/// their next hop and counted by kind (`request`, `response`, `datagram`), at
/// warn: a flood toward one target prints its rising edge, a summary every few
/// seconds and its total.
pub fn unsent_waves() -> Arc<WaveSet<Unsent>> {
    WaveSet::with_payload(|hop: &str, r: &WaveReport, u: &Unsent| {
        const UNSENT: &str = "outbound message not sent";
        let (call_ref, label, reason) = (&u.call_ref, &u.label, u.reason);
        match &u.request_uri {
            Some(request_uri) => tracing::warn!(
                node = observe::node(),
                hop,
                %call_ref,
                %label,
                reason,
                %request_uri,
                edge = %r.edge,
                elapsed_ms = r.elapsed_ms,
                totals = %r.tally,
                "{UNSENT}"
            ),
            None => tracing::warn!(
                node = observe::node(),
                hop,
                %call_ref,
                %label,
                reason,
                edge = %r.edge,
                elapsed_ms = r.elapsed_ms,
                totals = %r.tally,
                "{UNSENT}"
            ),
        }
    })
}

/// Messages a worker that seals media keys held back for one (ADR-0095),
/// keyed by where: on a leg of a call, on none, or as they arrived. Each line
/// names the latest call, `-` for a message of none. At error: a stop on the
/// way out is a defect, though a peer may repeat what meets it.
#[cfg(feature = "media")]
pub fn key_waves() -> Arc<WaveSet<String>> {
    WaveSet::with_payload(|place: &str, r: &WaveReport, call_ref: &String| {
        tracing::error!(
            node = observe::node(),
            place,
            %call_ref,
            edge = %r.edge,
            elapsed_ms = r.elapsed_ms,
            totals = %r.tally,
            "a message held back for its media keys"
        );
    })
}

/// Messages and events that resolved to no call (`router::unroutable`), keyed
/// by class (`wire:ACK`, `wire:BYE:481`, `internal:timeout:OPTIONS`, …). Each
/// line names the class, why it resolved to nothing, and the most recent
/// example of its own episode (`sample`: its Call-ID or transaction branch),
/// so an episode of thousands prints a handful of lines that still point at
/// one real message.
pub struct UnroutableWaves {
    /// Each episode's payload is the (reason, sample) of its latest event.
    waves: Arc<WaveSet<(&'static str, String)>>,
}

impl Default for UnroutableWaves {
    fn default() -> Self {
        Self::new()
    }
}

impl UnroutableWaves {
    pub fn new() -> Self {
        let waves = WaveSet::with_payload(
            |class: &str, r: &WaveReport, (reason, sample): &(&'static str, String)| {
                tracing::info!(
                    node = observe::node(),
                    class,
                    reason,
                    sample = %sample,
                    edge = %r.edge,
                    elapsed_ms = r.elapsed_ms,
                    totals = %r.tally,
                    "unroutable"
                );
            },
        );
        Self { waves }
    }

    /// Record one event of `class`; `reason` says why it resolved to no call
    /// and `sample` identifies it. The sample lives with its episode, at most
    /// [`observe::MAX_KEYS`] of them.
    pub fn record(&self, class: &str, reason: &'static str, sample: String) {
        self.waves.record_with(class, "events", 1, (reason, sample));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Classes a peer can mint (one per method token) open at most
    /// [`observe::MAX_KEYS`] episodes, each line naming its own class's sample.
    #[tokio::test(start_paused = true)]
    async fn the_samples_stay_bounded_whatever_the_classes() {
        let (_guard, log) = observe_testkit::test_buffer();
        let waves = UnroutableWaves::new();
        for i in 0..(observe::MAX_KEYS * 4) {
            waves.record(&format!("wire:X{i}:405"), "r", format!("call_id=c{i}"));
        }
        let lines = log.matching("unroutable");
        assert_eq!(lines.len(), observe::MAX_KEYS);
        for (i, line) in lines.iter().enumerate() {
            assert!(line.contains(&format!("class=wire:X{i}:405")), "{}", line.line());
            assert!(line.contains(&format!("sample=call_id=c{i} ")), "{}", line.line());
        }
    }

    /// A storm of one class prints a handful of lines, each naming the class,
    /// its reason and a real example.
    #[tokio::test(start_paused = true)]
    async fn an_unroutable_storm_prints_a_handful_of_lines_with_a_sample() {
        let (_guard, log) = observe_testkit::test_buffer();
        let waves = UnroutableWaves::new();
        for i in 0..5_000 {
            waves.record("wire:BYE:481", "no-ruri-callref-no-index", format!("call_id=c{i}"));
        }
        tokio::task::yield_now().await;
        tokio::time::advance(observe::DEFAULT_IDLE_CLOSE_AFTER).await;
        tokio::task::yield_now().await;

        let lines = log.matching("unroutable");
        assert!(lines.len() <= 4, "5000 events must not print 5000 lines: {lines:?}");
        assert!(lines[0].contains("sample=call_id=c0"), "{}", lines[0].line());
        assert!(lines[0].contains("reason=no-ruri-callref-no-index"), "{}", lines[0].line());
        let last = lines.last().expect("the episode closes");
        assert!(last.contains("edge=falling") && last.contains("events=5000"), "{}", last.line());
        assert!(last.contains("sample=call_id=c4999"), "{}", last.line());
    }

    /// A flood of unsent requests toward one hop prints a handful of warn
    /// lines naming the target; an unsent response's line names none.
    #[tokio::test(start_paused = true)]
    async fn an_unsent_flood_prints_a_handful_of_warn_lines() {
        let (_guard, log) = observe_testkit::test_buffer();
        let waves = unsent_waves();
        let unsent = |request_uri: Option<&str>| Unsent {
            call_ref: "c".into(),
            label: "BYE → a".into(),
            reason: "unaddressable",
            request_uri: request_uri.map(str::to_string),
        };
        for _ in 0..2_000 {
            waves.record_with(
                "peer.invalid:5060",
                "request",
                1,
                unsent(Some("sip:a@peer.invalid")),
            );
        }
        waves.record_with("other.invalid:5060", "response", 1, unsent(None));
        tokio::task::yield_now().await;
        tokio::time::advance(observe::DEFAULT_IDLE_CLOSE_AFTER).await;
        tokio::task::yield_now().await;

        let lines = log.matching("not sent");
        let toward = |hop: &str| -> Vec<_> {
            lines.iter().filter(|l| l.contains(&format!("hop={hop}"))).collect()
        };
        let flood = toward("peer.invalid:5060");
        assert!(flood.len() <= 4, "2000 messages must not print 2000 lines: {}", flood.len());
        assert!(flood
            .iter()
            .all(|l| l.level == "WARN" && l.contains("request_uri=sip:a@peer.invalid")));
        assert!(flood.last().is_some_and(|l| l.contains("request=2000")), "the total is counted");
        let response = toward("other.invalid:5060");
        assert!(!response.is_empty() && response.iter().all(|l| !l.contains("request_uri")));
    }

    /// Two successive episodes of one class: each episode's lines name its
    /// own reason and sample.
    #[tokio::test(start_paused = true)]
    async fn each_successive_episode_names_its_own_sample() {
        let (_guard, log) = observe_testkit::test_buffer();
        let waves = UnroutableWaves::new();
        waves.record("wire:ACK", "no-dialog", "call_id=old".into());
        tokio::task::yield_now().await;
        tokio::time::advance(observe::DEFAULT_IDLE_CLOSE_AFTER).await;
        tokio::task::yield_now().await;
        waves.record("wire:ACK", "no-transaction", "call_id=new".into());
        tokio::task::yield_now().await;
        tokio::time::advance(observe::DEFAULT_IDLE_CLOSE_AFTER).await;
        tokio::task::yield_now().await;

        let lines = log.matching("unroutable");
        let shape: Vec<_> = lines
            .iter()
            .map(|l| {
                let edge =
                    ["rising", "falling"].into_iter().find(|e| l.contains(&format!("edge={e}")));
                let sample =
                    ["old", "new"].into_iter().find(|s| l.contains(&format!("sample=call_id={s}")));
                (edge, sample)
            })
            .collect();
        assert_eq!(
            shape,
            [
                (Some("rising"), Some("old")),
                (Some("falling"), Some("old")),
                (Some("rising"), Some("new")),
                (Some("falling"), Some("new")),
            ],
            "{lines:?}",
        );
        assert!(lines[3].contains("reason=no-transaction"), "{}", lines[3].line());
    }

    /// The traffic-independence guarantee at the site that would break it
    /// first: a 5000-call failover owes a handful of lines, and the last one
    /// carries the episode totals — including the self-releases that ended it.
    #[tokio::test(start_paused = true)]
    async fn a_five_thousand_call_takeover_prints_a_handful_of_lines() {
        let (_guard, log) = observe_testkit::test_buffer();
        let waves = takeover_waves();

        for _ in 0..5_000 {
            waves.record("w-3", "hydrated", 1);
        }
        for _ in 0..5_000 {
            waves.record("w-3", "resolved", 1);
        }
        for _ in 0..5_000 {
            waves.record("w-3", "self_released", 1);
        }
        waves.record("w-3", "stood_down", 1);
        waves.record("w-3", "refused_terminated", 1);
        // Let the episode's driver task arm its timer before moving the clock,
        // then advance exactly to the idle window that closes the episode.
        tokio::task::yield_now().await;
        tokio::time::advance(observe::DEFAULT_IDLE_CLOSE_AFTER).await;
        tokio::task::yield_now().await;

        let lines = log.matching("acting-backup takeover");
        assert!(lines.len() <= 4, "15002 events must not print 15002 lines: {lines:?}");
        assert!(lines[0].contains("edge=rising"), "{:?}", lines[0].line());
        let last = lines.last().expect("the episode closes");
        assert!(last.contains("edge=falling"), "{}", last.line());
        assert!(
            last.contains(
                "totals=hydrated=5000 resolved=5000 self_released=5000 stood_down=1 \
                 refused_terminated=1"
            ),
            "the falling edge carries the episode totals: {}",
            last.line(),
        );
        assert!(last.contains("peer=w-3"), "{}", last.line());
    }
}
