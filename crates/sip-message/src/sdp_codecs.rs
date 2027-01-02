//! The payload formats of a description's anchored stream
//! ([`crate::sdp_anchor`]): read ([`audio_formats`]), added to an offer
//! ([`with_formats`]), left out ([`without_formats`]), or set in place of an
//! answer's own ([`answer_in_formats`]). Which formats is the caller's to say:
//! nothing here knows a codec but by the static assignments of RFC 3551.
//!
//! Only the block of the anchored stream is edited, and in it only the lines
//! named: every other byte rides as written. An edit answers `None` where the
//! description is to be left as it is: its formats are not read, a format is not
//! to be written, or the result is past what a receiver of this stack takes
//! ([`DescriptionBound::DEFAULT`]).

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU16;

use crate::sdp_anchor::{is_anchored_stream, Walk};
use crate::sdp_answer::static_encoding;
use crate::sdp_bound::DescriptionBound;
use crate::sdp_doc::{extract_fmtps, extract_rtpmaps, media_line, parse_sdp_body, MediaLine};
use crate::whitespace::{is_wsp, trim};

/// The highest RTP payload type (RFC 3550 §5.1).
const HIGHEST: u8 = 127;

/// What an `rtpmap` binds a payload type to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioEncoding {
    /// As its author spells it: [`is_same`](Self::is_same) compares.
    pub name: String,
    pub clock: u32,
    /// 1 where the `rtpmap` states none (RFC 8866 §6.6).
    pub channels: u8,
}

impl AudioEncoding {
    /// Whether both name one encoding, in whatever case.
    pub fn is_same(&self, other: &Self) -> bool {
        self.name.eq_ignore_ascii_case(&other.name)
            && (self.clock, self.channels) == (other.clock, other.channels)
    }

    fn read(rtpmap: &str) -> Option<Self> {
        let mut fields = rtpmap.split('/');
        let (name, clock) = (fields.next()?, fields.next()?);
        let channels = fields.next().map_or(Some(1), |channels| channels.parse().ok())?;
        let read = Self { name: name.to_string(), clock: clock.parse().ok()?, channels };
        (fields.next().is_none() && read.is_written()).then_some(read)
    }

    fn is_written(&self) -> bool {
        let token = |byte: u8| byte.is_ascii_graphic() && byte != b'/';
        !self.name.is_empty()
            && self.name.bytes().all(token)
            && self.clock != 0
            && self.channels != 0
    }
}

/// A payload format of an audio stream, under its payload type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioFormat {
    pub number: u8,
    /// Its `rtpmap`, else the static assignment of its number (RFC 3551 §6);
    /// `None` where neither names one, or the `rtpmap` is off its grammar. Such a
    /// format is never written.
    pub encoding: Option<AudioEncoding>,
    /// The parameters of its `fmtp`, empty where it has none.
    pub fmtp: String,
}

impl AudioFormat {
    /// Its `rtpmap` line and its `fmtp` line, without their endings; `None` for
    /// one that is not to be written.
    fn lines(&self) -> Option<Vec<String>> {
        let Self { number, encoding, fmtp } = self;
        let encoding = encoding.as_ref().filter(|encoding| encoding.is_written())?;
        let printed = |byte: u8| byte == b'\t' || byte == b' ' || byte.is_ascii_graphic();
        if *number > HIGHEST || !fmtp.bytes().all(printed) {
            return None;
        }
        let AudioEncoding { name, clock, channels } = encoding;
        let channels = if *channels == 1 { String::new() } else { format!("/{channels}") };
        let rtpmap = format!("a=rtpmap:{number} {name}/{clock}{channels}");
        let fmtp = Some(trim(fmtp)).filter(|fmtp| !fmtp.is_empty());
        let fmtp = fmtp.map(|fmtp| format!("a=fmtp:{number} {fmtp}"));
        Some(std::iter::once(rtpmap).chain(fmtp).collect())
    }
}

/// What the anchored stream of a description states of its formats.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioFormats {
    /// The formats of its `m=` line, in order, a number repeated there once.
    pub listed: Vec<AudioFormat>,
    /// Every payload type it uses: those listed, and those an `rtpmap`, an
    /// `fmtp` or an `rtcp-fb` names with no format on the `m=` line.
    pub numbers: BTreeSet<u8>,
}

/// The formats of `sdp`'s anchored stream. `None` where it has none, where that
/// stream is not of RTP, and where its `m=` line lists no format or one that is
/// no payload type of 0 to 127.
pub fn audio_formats(sdp: &[u8]) -> Option<AudioFormats> {
    let doc = parse_sdp_body(sdp)?;
    let media = doc.media.iter().find(|media| is_anchored_stream(media))?;
    let order = listed_numbers(media)?;
    let rtpmaps = by_number(extract_rtpmaps(media));
    let mut fmtps = by_number(extract_fmtps(media));
    let bound = media.attributes.iter().filter_map(|attribute| Names::of(attribute.as_bytes()));
    let bound = bound.filter_map(|names| match names {
        Names::Format(number) => number,
        Names::PacketTime | Names::Nothing => None,
    });
    let numbers = order.iter().copied().chain(bound).collect();
    let listed = order.into_iter().map(|number| AudioFormat {
        number,
        encoding: match rtpmaps.get(&number) {
            Some(rtpmap) => AudioEncoding::read(rtpmap),
            None => static_encoding(&number.to_string()).and_then(AudioEncoding::read),
        },
        fmtp: fmtps.remove(&number).unwrap_or_default(),
    });
    Some(AudioFormats { listed: listed.collect(), numbers })
}

/// The payload types `media` lists, each once.
fn listed_numbers(media: &MediaLine) -> Option<Vec<u8>> {
    if !media.transport.split('/').any(|part| part.eq_ignore_ascii_case("RTP")) {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut listed = Vec::new();
    for format in &media.formats {
        let number = payload_type(format.as_bytes()).filter(|n| n.to_string() == *format)?;
        if seen.insert(number) {
            listed.push(number);
        }
    }
    (!listed.is_empty()).then_some(listed)
}

/// The value of the first pair of each payload type.
fn by_number(pairs: Vec<(String, String)>) -> BTreeMap<u8, String> {
    let mut first = BTreeMap::new();
    for (format, value) in pairs {
        if let Some(number) = payload_type(format.as_bytes()) {
            first.entry(number).or_insert(value);
        }
    }
    first
}

/// The payload type `token` states, leading zeros and all.
fn payload_type(token: &[u8]) -> Option<u8> {
    let digits = std::str::from_utf8(token).ok().filter(|t| t.bytes().all(|b| b.is_ascii_digit()));
    digits?.parse().ok().filter(|number| *number <= HIGHEST)
}

/// What an attribute is about, among what an edit looks for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Names {
    /// The format of this payload type (`rtpmap`, `fmtp`, `rtcp-fb`); `None`
    /// where it is none, as the `*` of an `rtcp-fb`.
    Format(Option<u8>),
    /// A `ptime` or a `maxptime`.
    PacketTime,
    Nothing,
}

impl Names {
    /// Of `attribute`, without its `a=`; `None` without a value.
    fn of(attribute: &[u8]) -> Option<Self> {
        let colon = attribute.iter().position(|byte| *byte == b':')?;
        let (name, value) = (attribute.get(..colon)?, attribute.get(colon.saturating_add(1)..)?);
        let is = |names: &[&str]| names.iter().any(|n| name.eq_ignore_ascii_case(n.as_bytes()));
        Some(if is(&["rtpmap", "fmtp", "rtcp-fb"]) {
            let token = value.split(|byte| is_wsp(*byte)).find(|token| !token.is_empty());
            Self::Format(token.and_then(payload_type))
        } else if is(&["ptime", "maxptime"]) {
            Self::PacketTime
        } else {
            Self::Nothing
        })
    }

    /// Of a line of a media block, its ending left out.
    fn of_line(line: &[u8]) -> Self {
        line.strip_prefix(b"a=").and_then(Self::of).unwrap_or(Self::Nothing)
    }
}

/// `sdp` with `added` after its own formats: each last in the `m=` line, its
/// `rtpmap` and its `fmtp` last in the block. `None` too where one has a number
/// the stream [uses](AudioFormats::numbers), or another of `added` has.
pub fn with_formats(sdp: &[u8], added: &[AudioFormat]) -> Option<Vec<u8>> {
    let held = audio_formats(sdp)?;
    if added.iter().any(|format| held.numbers.contains(&format.number)) {
        return None;
    }
    let lines = lines_of(added)?;
    let block = Block::of(sdp)?;
    let mut m_line = block.m_line.to_vec();
    m_line.truncate(m_line.iter().rposition(|byte| !is_wsp(*byte))?.saturating_add(1));
    for format in added {
        m_line.extend_from_slice(format!(" {}", format.number).as_bytes());
    }
    block.written(&m_line, |_| true, &lines)
}

/// `sdp` without the formats of the numbers `left_out`, nor the lines of its
/// block that name them. `None` too where no format would be left.
pub fn without_formats(sdp: &[u8], left_out: &BTreeSet<u8>) -> Option<Vec<u8>> {
    let held = audio_formats(sdp)?;
    let is_left = |number: &u8| left_out.contains(number);
    if !held.numbers.iter().any(is_left) {
        return Some(sdp.to_vec());
    }
    let kept: Vec<u8> = held.listed.iter().map(|f| f.number).filter(|n| !is_left(n)).collect();
    if kept.is_empty() {
        return None;
    }
    let block = Block::of(sdp)?;
    let keeps = |line: &[u8]| match Names::of_line(line) {
        Names::Format(Some(number)) => !is_left(&number),
        _ => true,
    };
    block.written(&block.listing(&kept), keeps, &[])
}

/// The answer `sdp` in `formats` alone, its author's own left out with all that
/// is about them: every `rtpmap`, `fmtp`, `rtcp-fb`, `ptime` and `maxptime` of
/// its block, and its `b=` lines. It states `ptime`, in milliseconds. `None`
/// too where `formats` is empty or repeats a number.
pub fn answer_in_formats(
    sdp: &[u8],
    formats: &[AudioFormat],
    ptime: NonZeroU16,
) -> Option<Vec<u8>> {
    audio_formats(sdp)?;
    let mut lines = lines_of(formats).filter(|lines| !lines.is_empty())?;
    lines.push(format!("a=ptime:{ptime}"));
    let block = Block::of(sdp)?;
    let numbers: Vec<u8> = formats.iter().map(|format| format.number).collect();
    let keeps = |line: &[u8]| !line.starts_with(b"b=") && Names::of_line(line) == Names::Nothing;
    block.written(&block.listing(&numbers), keeps, &lines)
}

/// The lines of `formats`; `None` where one is not to be written or has the
/// number of another.
fn lines_of(formats: &[AudioFormat]) -> Option<Vec<String>> {
    let mut seen = BTreeSet::new();
    let mut lines = Vec::new();
    for format in formats {
        if !seen.insert(format.number) {
            return None;
        }
        lines.extend(format.lines()?);
    }
    Some(lines)
}

/// A description cut at the block of its anchored stream.
struct Block<'a> {
    before: &'a [u8],
    /// The `m=` line without its ending.
    m_line: &'a [u8],
    /// The ending, CRLF for an `m=` line that has none.
    eol: &'a [u8],
    /// What follows the `m=` line's text up to the last line of the block that is
    /// not blank, its ending included.
    rest: &'a [u8],
    after: &'a [u8],
}

impl<'a> Block<'a> {
    fn of(sdp: &'a [u8]) -> Option<Self> {
        let mut walk = Walk::Session;
        let (mut at, mut start, mut end) = (0_usize, 0_usize, 0_usize);
        let mut m_line: &[u8] = &[];
        for line in sdp.split_inclusive(|byte| *byte == b'\n') {
            let text = without_ending(line);
            if let Some(value) = text.strip_prefix(b"m=") {
                walk = walk.past(&media_line(&String::from_utf8_lossy(value)));
                if walk == Walk::Anchored {
                    (start, m_line) = (at, text);
                }
            }
            at = at.saturating_add(line.len());
            if walk == Walk::Anchored && !text.is_empty() {
                end = at;
            }
        }
        let text_end = start.checked_add(m_line.len()).filter(|_| !m_line.is_empty())?;
        let rest = sdp.get(text_end..end)?;
        let eol = if rest.starts_with(b"\n") { &b"\n"[..] } else { &b"\r\n"[..] };
        Some(Self { before: sdp.get(..start)?, m_line, eol, rest, after: sdp.get(end..)? })
    }

    /// Its `m=` line listing `numbers` in place of its own.
    fn listing(&self, numbers: &[u8]) -> Vec<u8> {
        let value = self.m_line.strip_prefix(b"m=").unwrap_or(self.m_line);
        let fields = value.split(|byte| is_wsp(*byte)).filter(|field| !field.is_empty());
        let mut line = [b"m=", fields.take(3).collect::<Vec<_>>().join(&b' ').as_slice()].concat();
        for number in numbers {
            line.extend_from_slice(format!(" {number}").as_bytes());
        }
        line
    }

    /// The description with this block's `m=` line `m_line`, those of its other
    /// lines that `keeps` takes, and `added` after them.
    fn written(
        &self,
        m_line: &[u8],
        keeps: impl Fn(&[u8]) -> bool,
        added: &[String],
    ) -> Option<Vec<u8>> {
        let mut out = [self.before, m_line].concat();
        for (i, line) in self.rest.split_inclusive(|byte| *byte == b'\n').enumerate() {
            if i == 0 || keeps(without_ending(line)) {
                out.extend_from_slice(line);
            }
        }
        if !added.is_empty() && !out.ends_with(b"\n") {
            out.truncate(without_ending(&out).len());
            out.extend_from_slice(self.eol);
        }
        for line in added {
            out.extend_from_slice(line.as_bytes());
            out.extend_from_slice(self.eol);
        }
        out.extend_from_slice(self.after);
        DescriptionBound::DEFAULT.past(&out).is_none().then_some(out)
    }
}

/// `line` without its CRLF or LF.
fn without_ending(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

#[cfg(test)]
mod tests;
