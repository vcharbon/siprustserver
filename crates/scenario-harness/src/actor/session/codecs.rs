//! A party's audio codecs: its own description's, a wide list of PCMU, PCMA
//! and telephone-event (RFC 4733) under a dynamic payload type, PCMU and PCMA
//! without it, or PCMU alone.
//! Every list holds PCMU, so any two parties share a format. A payload type
//! keeps the one encoding it was bound to (RFC 3264 §8.3.2): telephone-event
//! moves only between numbers bound to nothing else.

/// The audio codecs a party states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Codecs {
    /// Its own description's, as written.
    #[default]
    Own,
    /// PCMU, PCMA and telephone-event under payload type `te`.
    Wide { te: u8 },
    /// PCMU and PCMA, no telephone-event.
    Voice,
    /// PCMU alone.
    Narrow,
}

/// How a party changes its codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecChange {
    /// To PCMU alone (RFC 3264 §8.3.2).
    Narrow,
    /// To PCMU and PCMA, telephone-event dropped.
    Trim,
    /// To the wide list, telephone-event under the other of its two dynamic
    /// payload types.
    Renumber,
    /// Back to the codecs it started the call with.
    Restore,
}

/// telephone-event's two payload types.
const TE: [u8; 2] = [101, 97];

impl Codecs {
    /// The codecs `self` changes to under `change`, `initial` being the ones
    /// the party started with.
    pub(super) fn changed(self, change: CodecChange, initial: Codecs) -> Codecs {
        match change {
            CodecChange::Narrow => Codecs::Narrow,
            CodecChange::Trim => Codecs::Voice,
            CodecChange::Restore => initial,
            CodecChange::Renumber => match self {
                Codecs::Wide { te } if te == TE[1] => Codecs::Wide { te: TE[0] },
                _ => Codecs::Wide { te: TE[1] },
            },
        }
    }

    /// The payload formats and the `a=rtpmap` lines of the list; `None` for
    /// the party's own.
    fn listed(self) -> Option<(Vec<String>, Vec<String>)> {
        match self {
            Codecs::Own => None,
            Codecs::Narrow => Some((vec!["0".into()], Vec::new())),
            Codecs::Voice => Some((vec!["0".into(), "8".into()], Vec::new())),
            Codecs::Wide { te } => Some((
                vec!["0".into(), "8".into(), te.to_string()],
                vec![format!("a=rtpmap:{te} telephone-event/8000")],
            )),
        }
    }
}

/// `own` with its first audio stream listing `codecs`: the stream's other
/// formats and their `a=rtpmap`/`a=fmtp` lines gone, the list's maps right
/// below its `m=` line.
pub(super) fn applied(own: &str, codecs: Codecs) -> String {
    let Some((formats, maps)) = codecs.listed() else { return own.to_string() };
    let mut out = String::with_capacity(own.len() + 64);
    let mut block = Block::Before;
    for line in own.split_inclusive('\n') {
        let bare = line.trim_end_matches(['\r', '\n']);
        if bare.starts_with("m=") {
            block = match block {
                Block::Before if bare.starts_with("m=audio ") => {
                    let fields: Vec<&str> = bare.splitn(4, ' ').collect();
                    if let [media, port, transport, ..] = fields.as_slice() {
                        out.push_str(&format!(
                            "{media} {port} {transport} {}\r\n",
                            formats.join(" ")
                        ));
                        maps.iter().for_each(|m| out.push_str(&format!("{m}\r\n")));
                        Block::Audio
                    } else {
                        out.push_str(line);
                        Block::After
                    }
                }
                Block::Before => {
                    out.push_str(line);
                    Block::Before
                }
                _ => {
                    out.push_str(line);
                    Block::After
                }
            };
            continue;
        }
        if block == Block::Audio && format_line(bare).is_some_and(|f| !formats.contains(&f.into()))
        {
            continue;
        }
        if block == Block::Audio && maps.iter().any(|m| m == bare) {
            continue;
        }
        out.push_str(line);
    }
    out
}

/// Where a line sits against the first audio stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Block {
    Before,
    Audio,
    After,
}

/// The payload format an `a=rtpmap` or `a=fmtp` line names.
fn format_line(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("a=rtpmap:").or_else(|| line.strip_prefix("a=fmtp:"))?;
    rest.split_whitespace().next()
}

#[cfg(test)]
mod tests;
