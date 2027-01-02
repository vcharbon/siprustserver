//! What the lines of a session description name, read with the leak check's
//! own eyes: each line cut by its grammar into the values that may name
//! someone — whatever the rewrite takes for a name — and every word and
//! number of them judged by the fakes the run wrote. What the description
//! states for the media stack alone is left out: a key, a source id, the
//! value of a format parameter a codec registers
//! ([`media_names::registered`]).

use std::collections::HashSet;

use sip_message::param_codec::decode_param;

use crate::anonymize::Fakes;
use crate::fake::address::Scope;
use crate::fake::names::{keeps_host, vocabulary};
use crate::identities::bodies::understood;
use crate::identities::PHONE_WIDTH;
use crate::rewrite::{addresses, media_names};

/// The words and the digit runs of the descriptions of `raw`, its protocol
/// text blanked, no fake explains.
pub(super) fn unexplained(
    raw: &[u8],
    scope: &Scope,
    fakes: &Fakes,
) -> (HashSet<Vec<u8>>, HashSet<Vec<u8>>) {
    let (mut words, mut digits) = (HashSet::new(), HashSet::new());
    let parts = crate::identities::body_parts(raw).into_iter();
    let descriptions =
        parts.filter(|p| p.media_type == "application/sdp" && understood(p, raw, scope.bodies()));
    for part in descriptions {
        let content = String::from_utf8_lossy(&raw[part.start..part.end]).into_owned();
        let values = content.lines().flat_map(stated);
        for value in values.filter(|v| !scope.keeps_text(v)) {
            judge(&decode_param(value), fakes, &mut words, &mut digits);
        }
    }
    (words, digits)
}

/// The values of one line that may name someone; the whole of one that states
/// no type, as a line does whose key is blanked with its head.
fn stated(line: &str) -> Vec<&str> {
    let typed = line.split_once('=');
    let typed = typed.filter(|(kind, _)| kind.len() == 1 && *kind == kind.to_ascii_lowercase());
    let Some((kind, rest)) = typed.filter(|(kind, _)| !kind.trim().is_empty()) else {
        return vec![line.trim()];
    };
    let field = |n: usize| rest.split_whitespace().nth(n).into_iter().collect::<Vec<_>>();
    match kind {
        "c" => field(2),
        "o" => rest.split_whitespace().skip(5).last().into_iter().collect(),
        "k" => rest.split_once(':').map(|(_, uri)| uri).into_iter().collect(),
        "a" => rest.split_once(':').map_or_else(Vec::new, |(name, value)| {
            attribute(&name.trim().to_ascii_lowercase(), value)
        }),
        _ => Vec::new(),
    }
}

fn attribute<'a>(name: &str, value: &'a str) -> Vec<&'a str> {
    let mut tokens = value.split_whitespace();
    match name {
        "msid" => tokens.collect(),
        "msid-semantic" => tokens.skip(1).collect(),
        "mid" | "group" => tokens.filter(|tag| identifies(tag)).collect(),
        "rtcp" => tokens.skip(3).collect(),
        "remote-candidates" => tokens.skip(1).step_by(3).collect(),
        "candidate" => {
            let all: Vec<&str> = tokens.collect();
            let related = all.iter().position(|t| t.eq_ignore_ascii_case("raddr")).map(|p| p + 1);
            [Some(4), related].into_iter().flatten().filter_map(|i| all.get(i).copied()).collect()
        }
        "fmtp" => {
            tokens.next();
            tokens.next().map_or_else(Vec::new, |first| {
                let at = first.as_ptr() as usize - value.as_ptr() as usize;
                format(&value[at..])
            })
        }
        "ssrc" => {
            let Some((id, stated)) = value.split_once(':') else { return Vec::new() };
            match id.split_whitespace().nth(1).unwrap_or_default().to_ascii_lowercase().as_str() {
                "previous-ssrc" => Vec::new(),
                "fmtp" => attribute("fmtp", stated),
                _ => vec![stated.trim()],
            }
        }
        _ => Vec::new(),
    }
}

/// The values of a format's parameters that are no codec's: between two `;`,
/// each stretch that opens on a name no codec registers, or on a token that
/// states none, up to the next name. A codec's value goes on behind its `,`.
fn format(parameters: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for segment in parameters.split(';') {
        let at = |token: &str| token.as_ptr() as usize - segment.as_ptr() as usize;
        let (mut codec, mut from) = (false, None);
        let mut before = "";
        for token in segment.split_whitespace() {
            let name = token.split('=').next().unwrap_or_default();
            let goes_on = codec && (before.ends_with([',', '=']) || token.starts_with('='));
            if !goes_on && (token.contains('=') || from.is_none()) {
                let end = at(token);
                out.extend(from.take().map(|from: usize| &segment[from..end]));
                codec = media_names::registered(name.as_bytes());
                let codes = media_names::event_codes(token.as_bytes());
                let value = at(token) + if token.contains('=') { name.len() + 1 } else { 0 };
                from = (!codec && !codes).then_some(value);
            }
            before = token;
        }
        out.extend(from.map(|from| &segment[from..]));
    }
    out
}

/// Whether a stream's tag says more than a stream's tag does.
fn identifies(tag: &str) -> bool {
    let tag = decode_param(tag);
    let labels: Vec<&str> = tag.split('.').collect();
    let dotted = labels.len() > 1
        && labels.iter().all(|l| !l.is_empty())
        && labels.last().is_some_and(|l| l.starts_with(|c: char| c.is_ascii_alphabetic()));
    let wide = tag.split(|c: char| !c.is_ascii_digit()).any(|run| run.len() >= PHONE_WIDTH);
    tag.contains('@') || dotted || wide
}

/// Every word of `value` and every digit run of a number it writes, in one
/// run or in groups, that no fake explains. A URI's scheme and the names of
/// its parameters are vocabulary, and so is a host the anonymiser keeps.
fn judge(value: &str, fakes: &Fakes, words: &mut HashSet<Vec<u8>>, digits: &mut HashSet<Vec<u8>>) {
    let mut value = value.as_bytes().to_vec();
    for (start, end) in addresses::literals(&value) {
        value[start..end].fill(b' ');
    }
    let word_byte = |b: &u8| b.is_ascii_alphanumeric() || *b >= 0x80;
    let host_byte = |b: u8| word_byte(&b) || matches!(b, b'.' | b'-' | b'_');
    let mut group: Vec<(Vec<u8>, bool)> = Vec::new();
    let mut i = 0;
    while i <= value.len() {
        let joins = value.get(i).is_some_and(|b| b"-.() ".contains(b));
        if !value.get(i).is_some_and(word_byte) {
            if !joins {
                close(&mut group, digits);
            }
            i += 1;
            continue;
        }
        let end = i + value[i..].iter().take_while(|b| word_byte(b)).count();
        let word = &value[i..end];
        if word.iter().all(u8::is_ascii_digit) {
            let wrote =
                word.iter().all(|b| *b == b'0') || fakes.wrote_digits(word) || fakes.contains(word);
            group.push((word.to_vec(), wrote));
        } else {
            close(&mut group, digits);
            let scheme = value[end..].starts_with(b"://")
                || (value.get(end) == Some(&b':')
                    && media_names::scheme(&String::from_utf8_lossy(word)));
            let parameter = value.get(end) == Some(&b'=')
                && i > 0
                && matches!(value[i - 1], b'?' | b'&' | b';');
            let from = value[..i].iter().rposition(|b| !host_byte(*b)).map_or(0, |p| p + 1);
            let to = end + value[end..].iter().take_while(|b| host_byte(**b)).count();
            let host = String::from_utf8_lossy(&value[from..to]);
            let kept = host.contains('.') && keeps_host(&host);
            let text = String::from_utf8_lossy(word);
            if !(scheme || parameter || kept || vocabulary(&text) || super::explained(word, fakes))
            {
                words.insert(word.to_ascii_lowercase());
            }
        }
        i = end;
    }
}

/// Ends a number written in `group`s: one as wide as a phone number gives up
/// its groups no fake explains.
fn close(group: &mut Vec<(Vec<u8>, bool)>, digits: &mut HashSet<Vec<u8>>) {
    let width: usize = group.iter().map(|(run, _)| run.len()).sum();
    let left = group.drain(..).filter(|(_, wrote)| !wrote);
    if width >= PHONE_WIDTH {
        digits.extend(left.map(|(run, _)| run));
    }
}
