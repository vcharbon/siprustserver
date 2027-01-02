//! The payload formats of a description's anchored stream
//! ([`crate::sdp_anchor`]): read ([`audio_formats`]), added to an offer
//! ([`with_formats`]), left out ([`without_formats`]), or set in place of an
//! answer's own ([`answer_in_formats`]), and the stream's other attributes left
//! out by name ([`without_attributes`]). Which formats is the caller's to say:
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
use crate::sdp_doc::{is_non_zero_int_or_real, media_line, parse_sdp_body, MediaLine};
use crate::whitespace::{is_wsp, trim};

/// The highest RTP payload type (RFC 3550 §5.1).
const HIGHEST: u8 = 127;

/// The attributes whose value opens with a payload type.
const OF_A_FORMAT: [&str; 3] = ["rtpmap", "fmtp", "rtcp-fb"];
/// Those that say how an author packs its stream, and by which sources.
const OF_ITS_AUTHOR: [&str; 4] = ["ptime", "maxptime", "ssrc", "ssrc-group"];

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
        let channels = fields.next().map_or(Some(1), |channels| digits(channels)?.parse().ok())?;
        let read = Self { name: name.to_string(), clock: digits(clock)?.parse().ok()?, channels };
        (fields.next().is_none() && read.is_written()).then_some(read)
    }

    fn is_written(&self) -> bool {
        !self.name.is_empty()
            && self.name.bytes().all(is_token)
            && self.clock != 0
            && self.channels != 0
    }
}

/// Whether `byte` is a `token-char` (RFC 8866 §9).
fn is_token(byte: u8) -> bool {
    byte.is_ascii_graphic() && !b"\"(),/:;<=>?@[\\]".contains(&byte)
}

/// `text` where it is digits alone.
fn digits(text: &str) -> Option<&str> {
    text.bytes().all(|byte| byte.is_ascii_digit()).then_some(text)
}

/// A payload format of an audio stream, under its payload type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioFormat {
    pub number: u8,
    /// Its `rtpmap`, else the static assignment of its number (RFC 3551 §6);
    /// `None` where neither names one, or an `rtpmap` of its number is off its
    /// grammar. Such a format is never written.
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
    /// Its `ptime` in whole milliseconds, a fraction cut.
    pub ptime: Option<NonZeroU16>,
    /// Its `maxptime`, likewise.
    pub maxptime: Option<NonZeroU16>,
}

/// The formats of `sdp`'s anchored stream. `None` where it has none, where that
/// stream is not of RTP, and where its `m=` line lists no format or one that is
/// no payload type of 0 to 127.
pub fn audio_formats(sdp: &[u8]) -> Option<AudioFormats> {
    let doc = parse_sdp_body(sdp)?;
    let media = doc.media.iter().find(|media| is_anchored_stream(media))?;
    let order = listed_numbers(media)?;
    let mut numbers: BTreeSet<u8> = order.iter().copied().collect();
    let (mut rtpmaps, mut fmtps) = (BTreeMap::new(), BTreeMap::new());
    let (mut ptime, mut maxptime) = (None, None);
    for (name, value) in media.attributes.iter().map(|attribute| parts(attribute)) {
        if let Some((number, said)) = of_a_format(name, value) {
            numbers.insert(number);
            if name.eq_ignore_ascii_case("rtpmap") {
                rtpmaps.entry(number).or_insert_with(|| AudioEncoding::read(said));
            } else if name.eq_ignore_ascii_case("fmtp") {
                fmtps.entry(number).or_insert_with(|| said.to_string());
            }
        } else if name.eq_ignore_ascii_case("ptime") {
            ptime = ptime.or_else(|| milliseconds(value));
        } else if name.eq_ignore_ascii_case("maxptime") {
            maxptime = maxptime.or_else(|| milliseconds(value));
        }
    }
    let by_assignment = |number: u8| AudioEncoding::read(static_encoding(&number.to_string())?);
    let listed = order.into_iter().map(|number| AudioFormat {
        number,
        encoding: rtpmaps.remove(&number).unwrap_or_else(|| by_assignment(number)),
        fmtp: fmtps.remove(&number).unwrap_or_default(),
    });
    Some(AudioFormats { listed: listed.collect(), numbers, ptime, maxptime })
}

/// The payload types `media` lists, each once.
fn listed_numbers(media: &MediaLine) -> Option<Vec<u8>> {
    if !media.transport.split('/').any(|part| part.eq_ignore_ascii_case("RTP")) {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut listed = Vec::new();
    for format in &media.formats {
        let number = payload_type(format).filter(|n| n.to_string() == *format)?;
        if seen.insert(number) {
            listed.push(number);
        }
    }
    (!listed.is_empty()).then_some(listed)
}

/// The payload type `token` states, leading zeros and all.
fn payload_type(token: &str) -> Option<u8> {
    digits(token)?.parse().ok().filter(|number| *number <= HIGHEST)
}

/// The whole milliseconds of a packet time.
fn milliseconds(value: &str) -> Option<NonZeroU16> {
    let value = Some(trim(value)).filter(|value| is_non_zero_int_or_real(value))?;
    value.split('.').next()?.parse().ok()
}

/// The name and the value of `attribute`, without its `a=`; the value empty
/// where it has none.
fn parts(attribute: &str) -> (&str, &str) {
    attribute.split_once(':').unwrap_or((attribute, ""))
}

/// The payload type the attribute `name` of `value` is about, and what it says
/// of it; `None` where it is about none, as an `rtcp-fb` of `*`.
fn of_a_format<'a>(name: &str, value: &'a str) -> Option<(u8, &'a str)> {
    let value = is_one_of(name, &OF_A_FORMAT).then(|| trim(value))?;
    let (number, said) = value.split_once([' ', '\t']).unwrap_or((value, ""));
    Some((payload_type(number)?, trim(said)))
}

fn is_one_of(name: &str, names: &[&str]) -> bool {
    names.iter().any(|one| name.eq_ignore_ascii_case(one))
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
/// block that name them. One may still be named in the `fmtp` of a format kept,
/// as a `red` one's (RFC 2198 §5). `None` too where no format would be left.
pub fn without_formats(sdp: &[u8], left_out: &BTreeSet<u8>) -> Option<Vec<u8>> {
    let held = audio_formats(sdp)?;
    let is_left = |number: &u8| left_out.contains(number);
    let block = Block::of(sdp)?;
    if !held.numbers.iter().any(is_left) {
        return block.written(block.m_line, |_| true, &[]);
    }
    let kept: Vec<u8> = held.listed.iter().map(|f| f.number).filter(|n| !is_left(n)).collect();
    if kept.is_empty() {
        return None;
    }
    let keeps = |(name, value): (&str, &str)| {
        !of_a_format(name, value).is_some_and(|(number, _)| is_left(&number))
    };
    block.written(&block.listing(&kept), |line| attribute(line).is_none_or(keeps), &[])
}

/// `sdp` without the attributes of its anchored stream that `names` names, in
/// whatever case.
pub fn without_attributes(sdp: &[u8], names: &[&str]) -> Option<Vec<u8>> {
    audio_formats(sdp)?;
    let block = Block::of(sdp)?;
    let keeps = |line: &str| attribute(line).is_none_or(|(name, _)| !is_one_of(name, names));
    block.written(block.m_line, keeps, &[])
}

/// The name and the value of the attribute `line` is, where it is one.
fn attribute(line: &str) -> Option<(&str, &str)> {
    line.strip_prefix("a=").map(parts)
}

/// The answer `sdp` in `formats` alone, its author's own left out with all that
/// is about them: every `rtpmap`, `fmtp`, `rtcp-fb`, `ptime`, `maxptime`, `ssrc`
/// and `ssrc-group` of its block, and its `b=` lines. It states `ptime`, in milliseconds. `None`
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
    let goes = |name: &str| is_one_of(name, &OF_A_FORMAT) || is_one_of(name, &OF_ITS_AUTHOR);
    let keeps = |line: &str| match attribute(line) {
        Some((name, _)) => !goes(name),
        None => !line.starts_with("b="),
    };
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
        keeps: impl Fn(&str) -> bool,
        added: &[String],
    ) -> Option<Vec<u8>> {
        let mut out = [self.before, m_line].concat();
        for (i, line) in self.rest.split_inclusive(|byte| *byte == b'\n').enumerate() {
            if i == 0 || keeps(&String::from_utf8_lossy(without_ending(line))) {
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
