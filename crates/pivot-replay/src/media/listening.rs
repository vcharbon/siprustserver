//! What a leg's endpoint played out of what it heard, on the trace's clock:
//! its tape through the receiver ([`rtp_player_core::play_out`]) at a
//! stated depth, decoding one payload type, its instants moved from its
//! player's clock to the trace's by the packets both hold. Refused where
//! that audio is not whole: the tape dropped packets past its bound, the
//! playout passed its timeline's bound, or the trace shows the leg taking
//! more sources than its listener reads, a source refused being neither
//! taped nor counted on the tape. A tape that holds nothing is whole: its
//! endpoint played silence. Pure.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::time::Duration;

use rtp_player_core::{play_out, Limits, PlayoutConfig, Tape};
use rtp_trace::MediaTrace;

use super::director::LegRun;
use super::figures::{numbered, Numbered};

/// The audio an endpoint played, its first sample at `from` on the
/// trace's clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Listening {
    pub(crate) from: Duration,
    pub(crate) samples: Vec<i16>,
}

/// What `run`'s endpoint played of its tape, that of its socket `on` where
/// one is named, decoding `payload_type`
/// through a buffer of `depth`, its instants on `trace`'s clock; why it is
/// not whole where it is not.
pub(crate) fn listening(
    run: &LegRun,
    on: Option<&str>,
    payload_type: u8,
    depth: Duration,
    trace: &MediaTrace,
) -> Result<Listening, String> {
    let limits = Limits::default();
    let leg = &run.plan.leg;
    let hearing: BTreeSet<SocketAddr> = run.hears_at(on).into_iter().map(|(_, at)| at).collect();
    let tape = run.tape_on(on);
    let sources = hearing.iter().map(|at| sources_taken(*at, trace)).max().unwrap_or(0);
    if sources > limits.sources {
        return Err(format!(
            "leg {leg}'s endpoint took {sources} sources, past the {} its listener reads",
            limits.sources
        ));
    }
    if tape.dropped > 0 {
        return Err(format!("leg {leg}'s tape dropped {} packets past its bound", tape.dropped));
    }
    let config = PlayoutConfig { payload_type, depth, max_samples: limits.pcm_samples };
    let played = play_out(&tape, config);
    if played.truncated {
        return Err(format!("leg {leg}'s playout passed its timeline's bound"));
    }
    if played.samples.is_empty() {
        return Ok(Listening { from: Duration::ZERO, samples: Vec::new() });
    }
    let shift = clock_shift_us(&tape, &hearing, trace).ok_or_else(|| {
        format!("leg {leg}: no packet its tape holds is in the trace, its clock does not translate")
    })?;
    let from_us =
        i128::try_from(played.from.as_micros()).unwrap_or(i128::MAX).saturating_add(shift);
    let from_us = u64::try_from(from_us)
        .map_err(|_| format!("leg {leg}'s playout starts before the trace's clock"))?;
    Ok(Listening { from: Duration::from_micros(from_us), samples: played.samples })
}

/// The sources (SSRCs) `trace` shows taken at `local` and at the RTCP port
/// above it: every source its listener keeps a state of.
fn sources_taken(local: SocketAddr, trace: &MediaTrace) -> usize {
    let rtcp = SocketAddr::new(local.ip(), local.port().saturating_add(1));
    let taken = trace.records().iter().filter(|r| r.to == local || r.to == rtcp);
    taken.filter_map(|r| r.seen.ssrc()).map(|ssrc| ssrc.get()).collect::<BTreeSet<u32>>().len()
}

/// The µs that move an instant of `tape`, read at `hearing`, onto `trace`'s clock: the
/// median, over the packets its tape holds, of the instant the trace shows
/// the packet arriving less the one the tape read it at; `None` where the
/// trace shows none of them.
pub(super) fn clock_shift_us(
    tape: &Tape,
    hearing: &BTreeSet<SocketAddr>,
    trace: &MediaTrace,
) -> Option<i128> {
    let mut arrived: BTreeMap<Numbered, u64> = BTreeMap::new();
    for record in trace.records().iter().filter(|r| hearing.contains(&r.to)) {
        if let Some(n) = numbered(record) {
            arrived.entry(n).or_insert(record.at_ms);
        }
    }
    let mut shifts: Vec<i128> = tape
        .packets
        .iter()
        .filter_map(|packet| {
            let at_ms =
                arrived.get(&(packet.ssrc.get(), packet.seq.get(), packet.timestamp.get()))?;
            let read_us = i128::try_from(packet.at.as_micros()).ok()?;
            Some(i128::from(*at_ms).saturating_mul(1000).saturating_sub(read_us))
        })
        .collect();
    shifts.sort_unstable();
    shifts.get(shifts.len() / 2).copied()
}
