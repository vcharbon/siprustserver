//! The `m=` lines of a party's offer on a dialog it already described (RFC
//! 3264 §8): every earlier stream keeps its slot, in order, and a new stream
//! is added below them.

use super::answer::split;

/// One `m=` line: its media type, port, transport and format list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Slot {
    pub(super) media: String,
    port: u64,
    transport: String,
    formats: String,
}

impl Slot {
    /// Its port.
    pub(super) fn port(&self) -> u64 {
        self.port
    }

    /// Whether the stream is enabled: its port is not 0.
    pub(super) fn live(&self) -> bool {
        self.port != 0
    }
}

/// The `m=` lines of `text`, in order; a line whose port does not read is a
/// disabled stream.
pub(super) fn slots(text: &str) -> Vec<Slot> {
    text.split_inclusive('\n')
        .filter_map(|line| line.trim_end_matches(['\r', '\n']).strip_prefix("m="))
        .filter_map(|value| {
            let mut fields = value.splitn(4, ' ');
            let media = fields.next()?.to_string();
            let port = fields.next()?.split('/').next()?.parse().unwrap_or(0);
            let transport = fields.next()?.to_string();
            Some(Slot { media, port, transport, formats: fields.next().unwrap_or("").to_string() })
        })
        .collect()
}

/// `own` offered over `layout`, the `m=` lines of the party's previous
/// description on the dialog. Each slot takes the party's own section of its
/// media type and transport, the k-th such slot the k-th such section, where
/// `keeps(media, live)` holds of the slot; every other slot is disabled: port
/// 0 under its transport and formats as they were (§8.2). A section of `own`
/// no slot took follows them where `keeps(media, false)` holds (§8.1).
pub(super) fn fit(own: &str, layout: &[Slot], keeps: impl Fn(&str, bool) -> bool) -> String {
    let (head, sections) = split(own);
    let mine: Vec<(Slot, &str)> = sections
        .iter()
        .filter_map(|text| slots(text).into_iter().next().map(|slot| (slot, *text)))
        .collect();
    let mut taken = vec![false; mine.len()];
    let mut out = head.to_string();
    for (i, slot) in layout.iter().enumerate() {
        let rank = layout[..i].iter().filter(|s| same_kind(s, slot)).count();
        let own = mine.iter().enumerate().filter(|(_, (m, _))| same_kind(m, slot)).nth(rank);
        match own {
            Some((at, (_, text))) if keeps(&slot.media, slot.live()) => {
                taken[at] = true;
                out.push_str(text);
            }
            Some((at, _)) => {
                taken[at] = true;
                out.push_str(&disabled(slot));
            }
            None => out.push_str(&disabled(slot)),
        }
    }
    for ((slot, text), taken) in mine.iter().zip(taken) {
        if !taken && keeps(&slot.media, false) {
            out.push_str(text);
        }
    }
    out
}

/// Whether `a` and `b` are streams of one media type and transport.
fn same_kind(a: &Slot, b: &Slot) -> bool {
    a.media == b.media && a.transport == b.transport
}

/// `slot` disabled: port 0, its transport and formats as they were.
fn disabled(slot: &Slot) -> String {
    match slot.formats.is_empty() {
        true => format!("m={} 0 {}\r\n", slot.media, slot.transport),
        false => format!("m={} 0 {} {}\r\n", slot.media, slot.transport, slot.formats),
    }
}

#[cfg(test)]
mod tests;
