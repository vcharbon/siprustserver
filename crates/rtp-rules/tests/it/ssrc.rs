//! Rule 4 (RFC 3550 §5.1, §8): a path's source may change, a note in both
//! uses; a new source that continues the old one's numbering is a note of
//! its own.

use rtp_player_core::{Script, Verb};
use rtp_rules::{Fitness, Kind, Level};

use crate::records::{asserted, hand, kinds, ms, played, screened, talk, Rtp, ALICE, BOB};

/// The player's restart: a new SSRC, sequence and timestamp. When
/// screening, the new stream is fit with a note, not unfit.
#[test]
fn a_restart_in_mid_call_is_a_note_and_no_more() {
    let script = Script::say(vec![0; 800]).then(Verb::Restart).then(Verb::Say(vec![0; 800]));
    let sent = played(script, ms(0), ALICE, BOB);
    let report = asserted(sent.clone());
    assert_eq!(kinds(&report), [(Kind::SsrcChange, 1)]);
    assert_eq!(report.failing().count(), 0);
    let screen = screened(sent).screen();
    let fitnesses: Vec<Fitness> = screen.iter().map(|s| s.fitness).collect();
    assert_eq!(fitnesses.iter().filter(|v| **v == Fitness::FitWithNotes).count(), 1);
    assert_eq!(fitnesses.iter().filter(|v| **v == Fitness::Fit).count(), 1);
    assert_eq!(screen.iter().map(|s| s.packets).sum::<u64>(), 10);
}

#[test]
fn a_new_ssrc_numbered_after_the_old_ones_last_is_noted() {
    let mut sent = talk(0x4444, 3, 0);
    sent.push(hand(60, ALICE, BOB, Rtp { ssrc: 0x5555, ..Rtp::pcmu(0x4444, 3) }, 0xd5));
    let report = asserted(sent);
    assert_eq!(kinds(&report), [(Kind::SsrcChange, 1), (Kind::SsrcContinues, 1)]);
    assert!(report.findings().iter().all(|f| f.level == Level::Advisory));
    assert_eq!(report.findings()[0].fact, "SSRC 0x00005555 after 0x00004444");
}
