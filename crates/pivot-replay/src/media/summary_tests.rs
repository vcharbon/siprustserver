use super::*;

use scenario_harness::ListenerQuality;

use crate::media::figures::tests::{document, runs, sent_and_relayed, trace};
use crate::media::figures::{figures, peers};

/// Alice's stream of 30 packets of which Bob heard `heard`, and copies of
/// it as other streams, each changed by its `edit`.
fn streams(heard: &[u16], edits: &[fn(&mut StreamFigures)]) -> Figures {
    let trace = trace(&sent_and_relayed(30, heard));
    let mut figures = figures(&trace, &runs(10_000), &peers(&document()), ListenerQuality::DEFAULT);
    let first = figures.streams[0].clone();
    for (at, edit) in edits.iter().enumerate() {
        let mut other = StreamFigures { stream: at + 1, ..first.clone() };
        edit(&mut other);
        figures.streams.push(other);
    }
    figures
}

#[test]
fn it_states_the_worst_start_and_loss_of_the_streams_and_the_worse_of_their_bands() {
    let heard: Vec<u16> = (2..30).collect();
    let figures = streams(
        &heard,
        &[
            |s| (s.lost_ms, s.lost) = (260, Band::Degraded),
            |s| (s.heard, s.unheard, s.cut_ms, s.cut) = (0, true, 600, Band::Failing),
        ],
    );
    assert_eq!(
        summary(&figures),
        Some(MediaSummary {
            worst_start_ms: 600,
            worst_lost_ms: 260,
            band: Band::Failing,
            streams: 3,
            unheard: 1
        })
    );
}

#[test]
fn it_reads_only_the_streams_a_leg_of_their_call_can_hear() {
    let all: Vec<u16> = (0..30).collect();
    let figures = streams(&all, &[|s| (s.listened, s.cut_ms, s.cut) = (false, 900, Band::Failing)]);
    assert_eq!(
        summary(&figures),
        Some(MediaSummary {
            worst_start_ms: 0,
            worst_lost_ms: 0,
            band: Band::Normal,
            streams: 1,
            unheard: 0
        })
    );
    let mut none_heard = figures;
    none_heard.streams.retain(|s| !s.listened);
    assert_eq!(summary(&none_heard), None, "no stream a leg can hear");
}
