//! The audio a stream sent, rebuilt. The trace keeps each packet's payload
//! hash, never the payload, so the frames are encoded again from the script
//! the stream's player played (its leg's voice, [`super::voice`], through
//! [`super::script`] at its packet time, one packet time of samples a
//! frame), and each audio packet the trace shows sent is held to them in
//! order by its hash: the first frame from there with that hash is the
//! one it carried. A packet whose payload is no frame left of the script
//! refuses the rebuild: the audio sent is not known. Pure.

use std::time::Duration;

use media_harness::audio::SentFrame;
use pivot_schema::PivotV3;
use rtp_player_core::{Verb, CLOCK_RATE};
use rtp_trace::{MediaRecord, PayloadHash};

use super::director::LegRun;
use super::script::script;
use super::voice;

/// A frame of a stream sent: the trace's instant its packet left, in ms,
/// and its samples, decoded.
pub(crate) type Sent = (u64, SentFrame);

/// The frames of the audio packets among `sent`, the records of stream
/// `index` of `run`'s endpoint in send order, rebuilt from its script in
/// `document`; why not where a packet's payload is no frame of it.
pub(crate) fn sent_audio(
    sent: &[&MediaRecord],
    run: &LegRun,
    index: usize,
    document: &PivotV3,
) -> Result<Vec<Sent>, String> {
    let played = run
        .plan
        .plays
        .iter()
        .find(|played| played.index == index)
        .ok_or_else(|| format!("stream {index} is no stream leg {} plays", run.plan.leg))?;
    let at = document
        .legs
        .iter()
        .position(|leg| leg.id == run.plan.leg)
        .ok_or_else(|| format!("leg {} is no leg of the case", run.plan.leg))?;
    let codec = run.plan.codec();
    let ticks = u32::from(played.ptime_ms).saturating_mul(CLOCK_RATE) / 1000;
    let frame = usize::try_from(ticks).unwrap_or(1).max(1);
    let (said, _) = voice::of_leg(at);
    let frames: Vec<(PayloadHash, Vec<u8>)> = script(&played.stream, played.ptime_ms, &said)
        .verbs()
        .iter()
        .flat_map(|verb| match verb {
            Verb::Say(samples) => samples.chunks(frame).map(|chunk| codec.encode(chunk)).collect(),
            Verb::Silence(_) | Verb::Event(_) | Verb::Hold | Verb::Restart => Vec::new(),
        })
        .map(|payload| (PayloadHash::of(&payload), payload))
        .collect();
    let audio = sent.iter().filter(|record| {
        record.seen.rtp().is_some_and(|rtp| rtp.payload_type.get() == codec.payload_number())
    });
    let mut next = 0usize;
    let mut rebuilt = Vec::new();
    for (nth, record) in audio.enumerate() {
        let left = frames.get(next..).unwrap_or_default();
        let found =
            left.iter().position(|(hash, _)| *hash == record.seen.hash).ok_or_else(|| {
                format!(
                    "audio packet {nth} it sent is no frame of its script: its audio is not known"
                )
            })?;
        let Some((_, payload)) = left.get(found) else { break };
        let mut samples = Vec::with_capacity(payload.len());
        codec.decode_into(payload, &mut samples);
        rebuilt
            .push((record.at_ms, SentFrame { at: Duration::from_millis(record.at_ms), samples }));
        next = next.saturating_add(found).saturating_add(1);
    }
    Ok(rebuilt)
}
