//! The binding of a leg's endpoint before the run: each socket's player at
//! the first RTP port pair the host gives, its configuration, and the pairs
//! held for the leg's further streams.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use media_harness::player::{Player, PlayerConfig};
use rtp_player_core::Opening;
use rtp_trace::PayloadHash;
use sip_net::UdpEndpoint;
use sip_net_testkit::Beneath;

use super::path::Crossing;
use super::plan::LegPlan;
use super::plane::{MediaBinding, MediaPlane};
use super::script::EVENT_PAYLOAD_TYPE;
use super::secure::Secured;
use crate::Failure;

/// How many port pairs past the book's next one a leg's endpoint tries
/// before the cell is refused.
const PAIRS_TRIED: u16 = 64;

/// The shortest report interval (RFC 3550 §6.2).
const MIN_REPORT_INTERVAL: Duration = Duration::from_secs(5);

/// A socket of a party, its player on it.
pub(super) struct Bound {
    pub(super) player: Player,
    pub(super) local: SocketAddr,
    /// The public addresses its path's rebinds move it to, in order.
    pub(super) then: Vec<SocketAddr>,
    /// The first port past every pair it holds.
    pub(super) next_port: u16,
}

/// An RTP socket and the RTCP one on the port above.
type Pair = (Box<dyn UdpEndpoint>, Box<dyn UdpEndpoint>, SocketAddr);

/// The seed of the draws for the socket `name` of `plan`, its own one where
/// there is none, whatever port it binds: the plan's own, else the same on
/// every run.
fn seed_of(plan: &LegPlan, name: Option<&str>) -> u64 {
    let of = format!("{}/{}", plan.leg, name.unwrap_or_default());
    let of = plan.seed.map_or(of.clone(), |seed| format!("{seed:#x}/{of}"));
    PayloadHash::of(of.as_bytes()).get()
}

/// A player for the socket `name` of `plan`, its own one where there is
/// none, on `ip` before `crossing`, at the first pair from `from` that
/// binds, configured as `configured` says for its RTP address, its media
/// under `srtp` where there is one.
pub(super) async fn bound(
    plane: &dyn MediaPlane,
    plan: &LegPlan,
    (name, crossing): (Option<&str>, &Crossing),
    (ip, from): (IpAddr, u16),
    srtp: Option<&Arc<Secured>>,
    configured: impl Fn(SocketAddr) -> PlayerConfig,
) -> Result<Bound, Failure> {
    let beneath = srtp.map(|srtp| srtp.beneath(plan.ptime_ms()));
    let media = Binds { plane, beneath: beneath.as_ref() };
    let (rtp, rtcp, local) = pair(&media, plan, ip, from).await?;
    let mut next_port = local.port().saturating_add(2);
    let (mut rtp_then, mut rtcp_then, mut then) = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..plan.path.further_pairs() {
        let (rtp, rtcp, at) = pair(&media, plan, ip, next_port).await?;
        next_port = at.port().saturating_add(2);
        rtp_then.push(rtp);
        rtcp_then.push(rtcp);
        then.push(at);
    }
    let seed = seed_of(plan, name);
    let rtp = crossing.before(rtp, rtp_then, seed);
    let rtcp = crossing.before(rtcp, rtcp_then, seed.saturating_add(1));
    let player = Player::with_rtcp(rtp, rtcp, configured(local))
        .map_err(|e| Failure::Environment(format!("leg {}'s player: {e}", plan.leg)))?;
    Ok(Bound { player, local, then, next_port })
}

/// The binds of a party's own sockets, what stands beneath their record with
/// them.
struct Binds<'a> {
    plane: &'a dyn MediaPlane,
    beneath: Option<&'a Beneath>,
}

impl Binds<'_> {
    fn at(&self, addr: SocketAddr) -> MediaBinding<'_> {
        match self.beneath {
            Some(beneath) => self.plane.media_bind_over(addr, beneath.clone()),
            None => self.plane.media_bind(addr),
        }
    }
}

async fn pair(media: &Binds<'_>, plan: &LegPlan, ip: IpAddr, from: u16) -> Result<Pair, Failure> {
    for pair in 0..PAIRS_TRIED {
        let Some(port) = from.checked_add(pair.saturating_mul(2)) else { break };
        let Some(above) = port.checked_add(1) else { break };
        let Ok(rtp) = media.at(SocketAddr::new(ip, port)).await else { continue };
        let Ok(rtcp) = media.at(SocketAddr::new(ip, above)).await else { continue };
        return Ok((rtp, rtcp, SocketAddr::new(ip, port)));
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

/// The player of the socket `name` of `plan`, its own one where there is none,
/// bound at `local`: the codec and packet time of its first played stream; its
/// numberings the plan's seed's where it has one, the first of its own socket
/// opening where the plan states. Where a played stream had RTCP, the first
/// such one's reports on its own socket, as many as its capture shows at most (none where it
/// shows none), each its span over that count apart and never under
/// [`MIN_REPORT_INTERVAL`]; its listener taping what it hears where
/// `taping`.
pub(super) fn config(
    plan: &LegPlan,
    name: Option<&str>,
    local: SocketAddr,
    taping: bool,
) -> PlayerConfig {
    let mut config = PlayerConfig::for_address(local);
    config.listen.tape = taping;
    config.stream.codec = plan.codec();
    config.stream.opening = plan.opening.filter(|_| name.is_none());
    if plan.seed.is_some() {
        config.seed = seed_of(plan, name).wrapping_add(2);
        let opening = || Opening {
            seq: u16::try_from(config.seed & 0xffff).unwrap_or_default(),
            timestamp: u32::try_from(config.seed >> 32).unwrap_or_default(),
        };
        config.stream.opening = config.stream.opening.or_else(|| Some(opening()));
    }
    config.stream.ptime_ms = plan.ptime_ms();
    config.stream.event_payload_number = EVENT_PAYLOAD_TYPE;
    let reported = plan
        .plays
        .iter()
        .filter(|_| name.is_none())
        .find_map(|played| played.stream.rtcp.map(|rtcp| (played, rtcp)));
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
