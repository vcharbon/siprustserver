//! The dimensions a call drew, read back from its draw ([`crate::Drawn::desc`]).

use super::{Dim, Draw, TABLE};

/// How each note of a dimension's draw begins; the audio's are
/// `<party>:<word>(`.
const fn marks(dim: Dim) -> &'static [&'static str] {
    match dim {
        Dim::Cancel => &["cancel+"],
        Dim::Reattempt => &["reattempt:"],
        Dim::Jitter => &["jitter<"],
        Dim::Payload => {
            &["hdr:", "head:", "from-dn:", "to-dn:", "addr:", "text:", "route-self", "name:"]
        }
        Dim::Info => &["info(", "info-"],
        Dim::Decor => &["decor("],
        Dim::Nat => &["nat("],
        Dim::Contact => &["contact("],
        Dim::Tel => &["tel:"],
        Dim::Video => &["video("],
        Dim::Codecs => &["codecs("],
        Dim::BareFinal => &["bare-final("],
        Dim::OriginBreak => &["o-break("],
        Dim::Offer => &["offer:", "frame("],
        Dim::AckHold => &["ack-hold("],
        Dim::Answers => &["answers("],
        Dim::PrackHold => &["prack-hold("],
        Dim::Stray => &["stray("],
        Dim::StrayLate => &["stray-late("],
        Dim::Copy => &["copy("],
        Dim::LostMessage => &["lost-message:"],
        _ => &[],
    }
}

/// The dimensions `draw` names, in the table's order.
pub fn drawn_in(draw: &str) -> Vec<Dim> {
    let names = |dim: Dim, note: &str| match TABLE[dim as usize].draw {
        Draw::Audio => note
            .split_once(':')
            .and_then(|(_, change)| change.strip_prefix(dim.row().word))
            .is_some_and(|rest| rest.starts_with('(')),
        _ => marks(dim).iter().any(|mark| note.starts_with(mark)),
    };
    let named = |dim: &Dim| draw.split(' ').any(|note| names(*dim, note));
    TABLE.iter().map(|row| row.dim).filter(named).collect()
}
