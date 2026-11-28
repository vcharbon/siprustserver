//! [`LinkSettings`] — the replication link bounds a runner reads from env at
//! boot (ADR-0045), so each one is tuned by restarting a pod.
//!
//! ```text
//!   B2BUA_REPL_CONNECT_TIMEOUT_MS     one connect to a peer              (2000)
//!   B2BUA_REPL_BACKOFF_MAX_MS         the reconnect backoff's ceiling    (2000)
//!   B2BUA_REPL_IDLE_TIMEOUT_MS        a stream delivering nothing is left (2000)
//!   B2BUA_REPL_NOOP_INTERVAL_MS       the longest a served stream goes
//!                                     without a Noop, the heartbeat       (500)
//!   B2BUA_REPL_SEND_STALL_MS          a send blocked this long leaves the
//!                                     stream, either end                 (15000)
//!   B2BUA_REPL_OPEN_TIMEOUT_MS        an accepted connection with no
//!                                     opening request is closed          (4000)
//!   B2BUA_REPL_MAX_CONNECTIONS        inbound connections served at once (64)
//!   B2BUA_REPL_KEEPALIVE_IDLE_MS      TCP keepalive: idle before probing (5000)
//!   B2BUA_REPL_KEEPALIVE_INTERVAL_MS  TCP keepalive: between probes      (2000)
//!   B2BUA_REPL_KEEPALIVE_RETRIES      TCP keepalive: unanswered probes   (3)
//!   B2BUA_REPL_USER_TIMEOUT_MS        TCP_USER_TIMEOUT                   (15000)
//!   B2BUA_REPL_LOOKUP_TIMEOUT_MS      one peer name lookup               (2000)
//!   B2BUA_REPL_DEAD_PEER_TTL_MS       how long a peer's change log is kept
//!                                     after a flow last served it        (60000)
//!   B2BUA_REPL_BOOTSTRAP_HARD_TIMEOUT_MS  a cold flow's bound on reaching
//!                                     its peer and catching up           (10000)
//!   B2BUA_FREEZE_GAP_MS               a gap in this node's running that
//!                                     starts a thaw catch-up             (2000)
//!   B2BUA_THAW_CATCHUP_MS             how long a call's work waits for its
//!                                     backup to catch up after it        (2000)
//! ```
//!
//! The freeze gap is at most the idle timeout and the router age a backup
//! reads as live (2000 ms): a gap a backup could confirm a death across starts
//! a catch-up (ADR-0045 item 12).
//!
//! Unset takes the default. A value that is not a positive integer refuses the
//! boot naming its variable, and so does one the kernel would not take as
//! given: keepalive times not whole seconds or above 32767 s, more than 127
//! keepalive probes, a user timeout above `u32::MAX` ms. So does an idle
//! timeout under twice the `Noop` interval: a healthy quiet stream could be
//! left between two `Noop`s. The two span nodes (one node's pullers, its
//! peers' servers): raise the idle timeout first, the interval after.
//!
//! The `Noop` interval is one setting of the serve loop, applied to every
//! stream it serves, each flow's alike; it is the heartbeat a quiet stream
//! carries, and a position claim vouches for twice it. The idle timeout is
//! how long after a peer's last frame its stream reads down, and a stall of a
//! live peer longer than it makes the puller pull again from its watermark.
//! A proxy's dead verdict is confirmed once the Backup flow's stream is down,
//! at the verdict or that long after the peer's last frame, by one connect
//! made at once that is refused or runs out the connect timeout, after the
//! peer's address lookup (ADR-0047 D1): a node lost whole is taken over at
//! most idle + lookup + connect timeouts after the verdict, plus the idle
//! timeout again for a frozen process whose kernel takes the connect (6 to
//! 8 s by default), so all stay far below the orchestrator's force-delete of
//! an unreachable node's pod (minutes).
//! Neither is tied to the verdict's freshness window or hold: one wait runs
//! per peer, whatever notices arrive meanwhile, and a notice is checked fresh
//! when it arrives.
//!
//! The open timeout and the connection cap bound what a client that is not a
//! peer holds on the serving side; their relations are ADR-0045 item 5.
//!
//! The dead-peer TTL is an HA timer of the serving side: a peer log no flow
//! has served for that long is dropped, writes or not, so the log toward an
//! away backup holds the writes of one TTL at most (ADR-0055 §3). It decides
//! only whether a peer coming back with the same identity resumes warm from
//! its watermark or re-bootstraps cold. It must exceed the idle timeout plus
//! the backoff ceiling plus one connect: the longest a flow that blipped
//! takes to be read down and pull again, so a short blip resumes warm.
//!
//! The bootstrap hard timer bounds how long a cold flow waits to reach its
//! peer before it stops holding readiness (ADR-0011 X5, ADR-0014 §11), and how
//! long a serving node reads a peer's bootstrap in flight as no slow consumer
//! (ADR-0055 §3); every worker of a cluster runs the same value. Its relation
//! to the connect bounds is checked with the configuration
//! (`ConfigCheck`).

use std::time::Duration;

use b2bua::repl::{PullerConfig, ServeConfig, ThawBounds, ROUTER_AGE_BOUND};
use repl_net::SocketSettings;
use sip_clock::wall::millis_u64;

/// The replication link bounds, read once at boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LinkSettings {
    pub(crate) connect_timeout: Duration,
    pub(crate) backoff_max: Duration,
    pub(crate) idle_timeout: Duration,
    pub(crate) noop_interval: Duration,
    pub(crate) send_stall: Duration,
    pub(crate) open_timeout: Duration,
    pub(crate) max_connections: usize,
    pub(crate) socket: SocketSettings,
    pub(crate) lookup_timeout: Duration,
    pub(crate) dead_peer_ttl: Duration,
    pub(crate) bootstrap_hard_timeout: Duration,
    pub(crate) freeze_gap: Duration,
    pub(crate) thaw_catchup: Duration,
}

impl Default for LinkSettings {
    fn default() -> Self {
        let puller = PullerConfig::default();
        let serve = ServeConfig::default();
        let thaw = ThawBounds::default();
        Self {
            connect_timeout: Duration::from_millis(puller.connect_timeout_ms),
            backoff_max: Duration::from_millis(puller.backoff_max_ms),
            idle_timeout: Duration::from_millis(puller.idle_timeout_ms),
            noop_interval: serve.noop_interval,
            send_stall: serve.send_stall,
            open_timeout: serve.open_timeout,
            max_connections: serve.max_connections,
            socket: SocketSettings::default(),
            lookup_timeout: http_net::LOOKUP_BOUND,
            dead_peer_ttl: Duration::from_millis(
                u64::try_from(b2bua::repl::DEFAULT_DEAD_PEER_TTL_MS).unwrap_or(u64::MAX),
            ),
            bootstrap_hard_timeout: Duration::from_millis(puller.bootstrap_hard_timeout_ms),
            freeze_gap: thaw.freeze_gap,
            thaw_catchup: thaw.catch_up,
        }
    }
}

impl LinkSettings {
    /// Reads the link variables through `get`; `Err` names the variable.
    pub(crate) fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let d = Self::default();
        let ms = |key: &str, default: Duration| {
            positive(&get, key, millis_u64(default)).map(Duration::from_millis)
        };
        // The kernel counts keepalive times in whole seconds, at most 32 767.
        let keepalive_s = |key: &str, default: Duration| {
            let v = ms(key, default)?;
            match v.as_millis() {
                n if n % 1000 == 0 && n <= 32_767_000 => Ok(v),
                _ => Err(format!("{key} must be a whole number of seconds, 1 s to 32767 s")),
            }
        };
        let settings = Self {
            connect_timeout: ms("B2BUA_REPL_CONNECT_TIMEOUT_MS", d.connect_timeout)?,
            backoff_max: ms("B2BUA_REPL_BACKOFF_MAX_MS", d.backoff_max)?,
            idle_timeout: ms("B2BUA_REPL_IDLE_TIMEOUT_MS", d.idle_timeout)?,
            noop_interval: ms("B2BUA_REPL_NOOP_INTERVAL_MS", d.noop_interval)?,
            send_stall: ms("B2BUA_REPL_SEND_STALL_MS", d.send_stall)?,
            open_timeout: ms("B2BUA_REPL_OPEN_TIMEOUT_MS", d.open_timeout)?,
            max_connections: match positive(
                &get,
                "B2BUA_REPL_MAX_CONNECTIONS",
                u64::try_from(d.max_connections).unwrap_or(u64::MAX),
            )?
            .try_into()
            {
                Ok(n) => n,
                Err(_) => return Err("B2BUA_REPL_MAX_CONNECTIONS is too large".into()),
            },
            socket: SocketSettings {
                keepalive_idle: keepalive_s(
                    "B2BUA_REPL_KEEPALIVE_IDLE_MS",
                    d.socket.keepalive_idle,
                )?,
                keepalive_interval: keepalive_s(
                    "B2BUA_REPL_KEEPALIVE_INTERVAL_MS",
                    d.socket.keepalive_interval,
                )?,
                keepalive_retries: match positive(
                    &get,
                    "B2BUA_REPL_KEEPALIVE_RETRIES",
                    u64::from(d.socket.keepalive_retries),
                )?
                .try_into()
                {
                    Ok(n @ 1..=127) => n,
                    _ => return Err("B2BUA_REPL_KEEPALIVE_RETRIES must be 1 to 127".into()),
                },
                user_timeout: match ms("B2BUA_REPL_USER_TIMEOUT_MS", d.socket.user_timeout)? {
                    v if v.as_millis() <= u128::from(u32::MAX) => v,
                    _ => return Err("B2BUA_REPL_USER_TIMEOUT_MS is above 4294967295".into()),
                },
            },
            lookup_timeout: ms("B2BUA_REPL_LOOKUP_TIMEOUT_MS", d.lookup_timeout)?,
            dead_peer_ttl: ms("B2BUA_REPL_DEAD_PEER_TTL_MS", d.dead_peer_ttl)?,
            bootstrap_hard_timeout: ms(
                "B2BUA_REPL_BOOTSTRAP_HARD_TIMEOUT_MS",
                d.bootstrap_hard_timeout,
            )?,
            freeze_gap: ms("B2BUA_FREEZE_GAP_MS", d.freeze_gap)?,
            thaw_catchup: ms("B2BUA_THAW_CATCHUP_MS", d.thaw_catchup)?,
        };
        let freeze_cap = settings.idle_timeout.min(ROUTER_AGE_BOUND);
        if settings.freeze_gap > freeze_cap {
            return Err(format!(
                "B2BUA_FREEZE_GAP_MS ({} ms) must be at most B2BUA_REPL_IDLE_TIMEOUT_MS and the \
                 router age a backup reads as live ({} ms): a freeze a backup can confirm a \
                 death across must start a catch-up",
                settings.freeze_gap.as_millis(),
                freeze_cap.as_millis()
            ));
        }
        let floor = Duration::from_millis(PullerConfig::default().backoff_init_ms);
        if settings.backoff_max < floor {
            return Err(format!(
                "B2BUA_REPL_BACKOFF_MAX_MS must be at least the backoff floor ({} ms)",
                floor.as_millis()
            ));
        }
        if settings.idle_timeout < settings.noop_interval * 2 {
            return Err(format!(
                "B2BUA_REPL_IDLE_TIMEOUT_MS ({} ms) must be at least twice \
                 B2BUA_REPL_NOOP_INTERVAL_MS ({} ms)",
                settings.idle_timeout.as_millis(),
                settings.noop_interval.as_millis()
            ));
        }
        let blip = settings.idle_timeout + settings.backoff_max + settings.connect_timeout;
        if settings.dead_peer_ttl <= blip {
            return Err(format!(
                "B2BUA_REPL_DEAD_PEER_TTL_MS ({} ms) must exceed B2BUA_REPL_IDLE_TIMEOUT_MS + \
                 B2BUA_REPL_BACKOFF_MAX_MS + B2BUA_REPL_CONNECT_TIMEOUT_MS ({} ms)",
                settings.dead_peer_ttl.as_millis(),
                blip.as_millis()
            ));
        }
        Ok(settings)
    }

    /// The dead-peer TTL in the change log's unit.
    pub(crate) fn dead_peer_ttl_ms(&self) -> i64 {
        i64::try_from(self.dead_peer_ttl.as_millis()).unwrap_or(i64::MAX)
    }

    /// The thaw fence's bounds (ADR-0045 item 12).
    pub(crate) fn thaw(&self) -> ThawBounds {
        ThawBounds { freeze_gap: self.freeze_gap, catch_up: self.thaw_catchup }
    }

    /// The pullers' configuration: the default backoff floor, these link
    /// bounds, backoff ceiling and bootstrap hard timer.
    pub(crate) fn puller(&self) -> PullerConfig {
        PullerConfig {
            bootstrap_hard_timeout_ms: millis_u64(self.bootstrap_hard_timeout),
            connect_timeout_ms: millis_u64(self.connect_timeout),
            backoff_max_ms: millis_u64(self.backoff_max),
            idle_timeout_ms: millis_u64(self.idle_timeout),
            send_stall_ms: millis_u64(self.send_stall),
            ..PullerConfig::default()
        }
    }

    /// The serve loop's configuration.
    pub(crate) fn serve(&self) -> ServeConfig {
        ServeConfig {
            noop_interval: self.noop_interval,
            send_stall: self.send_stall,
            open_timeout: self.open_timeout,
            max_connections: self.max_connections,
        }
    }
}

/// `key` as a positive integer, `default` when unset.
pub(super) fn positive(
    get: &impl Fn(&str) -> Option<String>,
    key: &str,
    default: u64,
) -> Result<u64, String> {
    match get(key) {
        None => Ok(default),
        Some(raw) => match raw.trim().parse::<u64>() {
            Ok(v) if v > 0 => Ok(v),
            _ => Err(format!("{key} must be a positive integer, got {raw:?}")),
        },
    }
}

#[cfg(test)]
mod tests;
