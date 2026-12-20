//! `media` (§12): every stream names a declared leg, its start a step of
//! that leg (any step, where no capture placed it), on a captured case its
//! `observed` a call group the case was cut from, and its talkspurts and
//! payload types lie within its span.

use crate::lint::{Index, Report};
use crate::media::MediaStream;

pub(super) fn check(index: &Index<'_>, report: &mut Report) {
    let Some(media) = &index.pivot.media else { return };
    for (at, stream) in media.streams.iter().enumerate() {
        let path = format!("media.streams[{at}]");
        if !index.legs.contains(stream.leg.as_str()) {
            report.error(
                "media/leg-unknown",
                &path,
                format!("`leg` names {:?}, which is not declared", stream.leg),
                "name the leg whose description stated the stream",
            );
        }
        match index.steps.get(stream.start.step.as_str()) {
            None => report.error(
                "media/start-step-unknown",
                &path,
                format!("`start.step` names {:?}, which is no step", stream.start.step),
                "time the stream from a step of its leg",
            ),
            Some((_, step)) if step.leg != stream.leg && stream.observed.is_some() => report.error(
                "media/start-step-other-leg",
                &path,
                format!("`start.step` {:?} is a step of leg {:?}", step.id, step.leg),
                "time the stream from a step of its own leg",
            ),
            Some(_) => {}
        }
        if let Some(source) = &index.pivot.case.source {
            match &stream.observed {
                None => report.error(
                    "media/observed-missing",
                    &path,
                    "a stream of a captured case names no stream of its flows document",
                    "state `observed`: the group and stream the cut took it from",
                ),
                Some(observed) => {
                    let cut = u32::try_from(observed.group)
                        .is_ok_and(|group| source.call_groups.contains(&group));
                    if !cut {
                        report.error(
                            "media/group-not-cut",
                            &path,
                            format!(
                                "`observed.group` {} is no call group of the case",
                                observed.group
                            ),
                            "keep only the streams of `case.source.call_groups`",
                        );
                    }
                }
            }
        }
        if !within_span(stream) {
            report.error(
                "media/outside-span",
                &path,
                "a talkspurt or a payload type ends after the stream's span or before it starts",
                "state every instant of a stream after its first packet, within `span_us`",
            );
        }
    }
}

/// Whether every talkspurt and payload type of `stream` starts no later
/// than it ends and ends within its span.
fn within_span(stream: &MediaStream) -> bool {
    stream
        .talkspurts
        .iter()
        .map(|t| (t.from_us, t.until_us))
        .chain(stream.payload_types.iter().map(|p| (p.from_us, p.until_us)))
        .all(|(from, until)| from <= until && until <= stream.span_us)
}
