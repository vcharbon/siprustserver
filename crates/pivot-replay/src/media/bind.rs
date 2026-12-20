//! The binding of a leg's endpoint before the run: each socket's player at
//! the first RTP port pair the host gives, its configuration, and the pairs
//! held for the leg's further streams.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use media_harness::player::{Player, PlayerConfig};
use sip_net::UdpEndpoint;

use super::plan::LegPlan;
use super::plane::MediaPlane;
use super::script::EVENT_PAYLOAD_TYPE;
use crate::Failure;

/// How many port pairs past the book's next one a leg's endpoint tries
/// before the cell is refused.
const PAIRS_TRIED: u16 = 64;

/// The shortest report interval (RFC 3550 §6.2).
const MIN_REPORT_INTERVAL: Duration = Duration::from_secs(5);

/// A player for `plan` on `ip`, at the first pair from `from` that binds,
/// configured as `configured` says for its RTP address, and that address.
pub(super) async fn bound(
    plane: &dyn MediaPlane,
    plan: &LegPlan,
    ip: IpAddr,
    from: u16,
    configured: impl Fn(SocketAddr) -> PlayerConfig,
) -> Result<(Player, SocketAddr), Failure> {
    for pair in 0..PAIRS_TRIED {
        let Some(port) = from.checked_add(pair.saturating_mul(2)) else { break };
        let Some(above) = port.checked_add(1) else { break };
        let Ok(rtp) = plane.media_bind(SocketAddr::new(ip, port)).await else { continue };
        let Ok(rtcp) = plane.media_bind(SocketAddr::new(ip, above)).await else { continue };
        let local = SocketAddr::new(ip, port);
        let player = Player::with_rtcp(rtp, rtcp, configured(local))
            .map_err(|e| Failure::Environment(format!("leg {}'s player: {e}", plan.leg)))?;
        return Ok((player, local));
    }
    Err(Failure::Environment(format!(
        "leg {}: no RTP port pair from {from} binds on {ip} ({PAIRS_TRIED} tried)",
        plan.leg
    )))
}

/// The sockets holding `pairs` RTP port pairs on `ip`, contiguous, at the
/// first port from `from` where every one of them binds, and that port.
pub(super) async fn reserved(
    plane: &dyn MediaPlane,
    leg: &str,
    ip: IpAddr,
    from: u16,
    pairs: u16,
) -> Result<(Vec<Box<dyn UdpEndpoint>>, u16), Failure> {
    let span = pairs.max(1).saturating_mul(2);
    for pair in 0..PAIRS_TRIED {
        let Some(port) = from.checked_add(pair.saturating_mul(2)) else { break };
        let mut held = Vec::new();
        for offset in 0..span {
            let Some(at) = port.checked_add(offset) else { break };
            match plane.media_bind(SocketAddr::new(ip, at)).await {
                Ok(socket) => held.push(socket),
                Err(_) => break,
            }
        }
        if held.len() == usize::from(span) {
            return Ok((held, port));
        }
    }
    Err(Failure::Environment(format!(
        "leg {leg}: no {pairs} RTP port pair(s) from {from} bind on {ip} ({PAIRS_TRIED} tried)"
    )))
}

/// The player of `plan` bound at `local`: the codec and packet time of its
/// first played stream; where a played stream had RTCP, the first such
/// one's reports, as many as its capture shows at most (none where it
/// shows none), each its span over that count apart and never under
/// [`MIN_REPORT_INTERVAL`]; its listener taping what it hears where
/// `taping`.
pub(super) fn config(plan: &LegPlan, local: SocketAddr, taping: bool) -> PlayerConfig {
    let mut config = PlayerConfig::for_address(local);
    config.listen.tape = taping;
    config.stream.codec = plan.codec();
    config.stream.ptime_ms = plan.ptime_ms();
    config.stream.event_payload_number = EVENT_PAYLOAD_TYPE;
    let reported =
        plan.plays.iter().find_map(|played| played.stream.rtcp.map(|rtcp| (played, rtcp)));
    match reported {
        Some((played, rtcp)) if rtcp.packets > 0 => {
            let count = rtcp.packets;
            let interval =
                Duration::from_micros(played.stream.span_us / count).max(MIN_REPORT_INTERVAL);
            config.with_reports(interval, format!("{}@{local}", plan.leg)).with_report_limit(count)
        }
        Some(_) | None => config,
    }
}
