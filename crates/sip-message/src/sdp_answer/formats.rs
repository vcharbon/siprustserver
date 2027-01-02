//! Payload-format matching between two media lines (RFC 3264 §6.1): which
//! format of one line is the same payload format as a format of the other.

use lookup_map::LookupMap;

use super::exclusion::Allowed;
use crate::sdp_doc::{canonical_rtpmap, extract_fmtps, extract_rtpmaps, repeated_fmtps, MediaLine};

/// The payload format a format of a media line names: its encoding, lower-cased
/// and canonical (RFC 4566 §6), and for AMR / AMR-WB the `octet-align` mode,
/// which makes two formats of one encoding distinct payload formats (RFC 4867).
#[derive(Clone, PartialEq, Eq, Hash)]
struct PayloadFormat {
    encoding: String,
    alignment: Option<String>,
}

/// The payload formats the lines of one comparison name, numbered: a format is
/// compared by its number, whatever the length of its encoding.
#[derive(Default)]
pub(super) struct PayloadIds(LookupMap<PayloadFormat, usize>);

impl PayloadIds {
    fn of(&mut self, payload: PayloadFormat) -> usize {
        let next = self.0.len();
        *self.0.entry(payload).or_insert(next)
    }
}

/// One format as its line describes it.
struct Described {
    encoding: String,
    telephone_event: bool,
    /// Its number in the comparison's [`PayloadIds`].
    payload: usize,
    allowed: Allowed,
}

impl Described {
    fn is_same(&self, other: &Self) -> bool {
        self.payload == other.payload && self.allowed.meets(other.allowed)
    }
}

/// The formats of one line naming one payload format, by the first position
/// allowing each mode: at most one entry per bit of [`Allowed`], whatever the
/// number of formats.
struct FirstAllowing {
    covered: Allowed,
    entries: Vec<(Allowed, usize)>,
}

impl FirstAllowing {
    fn new() -> Self {
        Self { covered: Allowed::NONE, entries: Vec::new() }
    }

    /// Adds the format at `position`, past every position added.
    fn add(&mut self, allowed: Allowed, position: usize) {
        let first_here = allowed.without(self.covered);
        if first_here.meets(Allowed::ALL) {
            self.entries.push((first_here, position));
            self.covered = self.covered.with(allowed);
        }
    }

    /// Whether the first format of all is before `position` and excluded by
    /// `allowed`.
    fn starts_excluded_before(&self, position: usize, allowed: Allowed) -> bool {
        self.entries.first().is_some_and(|(first, at)| *at < position && !first.meets(allowed))
    }

    /// The first position whose format `allowed` does not exclude.
    fn meeting(&self, allowed: Allowed) -> Option<usize> {
        self.entries.iter().find(|(first, _)| first.meets(allowed)).map(|(_, at)| *at)
    }
}

/// The formats of one media line, each read once into the payload format it
/// names and indexed for matching, so pairing two lines costs O(formats +
/// attributes) whatever their counts.
pub(super) struct FormatTable<'a> {
    media: &'a MediaLine,
    described: LookupMap<&'a str, Described>,
    /// The first payload types naming each payload format.
    first: LookupMap<usize, FirstAllowing>,
    /// The first dynamic payload types naming each payload format.
    first_dynamic: LookupMap<usize, FirstAllowing>,
    /// The first position of each format that is no dynamic payload type.
    first_static: LookupMap<&'a str, usize>,
}

impl<'a> FormatTable<'a> {
    /// The formats of `media`, compared with those of the tables built under
    /// the same `ids`.
    pub(super) fn of(media: &'a MediaLine, ids: &mut PayloadIds) -> Self {
        let rtpmaps: LookupMap<String, String> = extract_rtpmaps(media).into_iter().collect();
        let fmtps: LookupMap<String, String> = extract_fmtps(media).into_iter().collect();
        let repeated = repeated_fmtps(media);
        let mut table = Self {
            media,
            described: LookupMap::new(),
            first: LookupMap::new(),
            first_dynamic: LookupMap::new(),
            first_static: LookupMap::new(),
        };
        for (i, format) in media.formats.iter().enumerate() {
            let format = format.as_str();
            if !is_dynamic(format) {
                table.first_static.entry(format).or_insert(i);
            }
            if !table.described.contains_key(format) {
                let Some(payload) = payload_format(format, media, &rtpmaps, &fmtps) else {
                    continue;
                };
                let params = fmtps.get(format).map(String::as_str).unwrap_or_default();
                let allowed = if repeated.contains(format) {
                    Allowed::ALL
                } else {
                    Allowed::by(&payload.encoding, params)
                };
                let encoding = payload.encoding.clone();
                let described = Described {
                    telephone_event: encoding.split('/').next() == Some("telephone-event"),
                    encoding,
                    payload: ids.of(payload),
                    allowed,
                };
                table.described.insert(format, described);
            }
            let described = table.described.get(format).filter(|_| payload_type(format).is_some());
            let Some(Described { payload, allowed, .. }) = described else { continue };
            let first = table.first.entry(*payload);
            first.or_insert_with(FirstAllowing::new).add(*allowed, i);
            if is_dynamic(format) {
                let first = table.first_dynamic.entry(*payload);
                first.or_insert_with(FirstAllowing::new).add(*allowed, i);
            }
        }
        table
    }

    /// The encoding `format` names on this line, if any.
    fn encoding(&self, format: &str) -> Option<&str> {
        self.described.get(format).map(|d| d.encoding.as_str())
    }

    pub(super) fn is_telephone_event(&self, format: &str) -> bool {
        self.described.get(format).is_some_and(|d| d.telephone_event)
    }

    /// The format of this line that is the same payload format as `format` of
    /// `from`: a dynamic format on either side matches the first naming its
    /// payload format that it does not exclude ([`Allowed`]), two static
    /// formats match by number ([`FormatTable::common_by_number`]), and a token
    /// that is no payload type matches itself alone.
    pub(super) fn counterpart(&self, format: &str, from: &FormatTable) -> Option<&'a str> {
        if payload_type(format).is_none() {
            return self
                .first_static
                .get(format)
                .and_then(|i| self.media.formats.get(*i))
                .map(String::as_str);
        }
        let described = from.described.get(format);
        let among = |first: &LookupMap<usize, FirstAllowing>| {
            described.and_then(|d| first.get(&d.payload)?.meeting(d.allowed))
        };
        let at = if is_dynamic(format) {
            among(&self.first)
        } else {
            let same = self.common_by_number(format, from);
            among(&self.first_dynamic).into_iter().chain(same).min()
        };
        at.and_then(|i| self.media.formats.get(i)).map(String::as_str)
    }

    /// The position of the static `format` where both lines list it. Bound to
    /// another payload format on each side, it does not stand in for a dynamic
    /// format an exclusion took out before it, on either line.
    fn common_by_number(&self, format: &str, from: &FormatTable) -> Option<usize> {
        let (here, there) = (self.first_static.get(format)?, from.first_static.get(format)?);
        let one_format = match (self.described.get(format), from.described.get(format)) {
            (Some(mine), Some(theirs)) => mine.is_same(theirs),
            _ => false,
        };
        let stands_in = self.took_out_before(*here, from.described.get(format))
            || from.took_out_before(*there, self.described.get(format));
        (one_format || !stands_in).then_some(*here)
    }

    /// Whether the first dynamic format of this line naming the payload format
    /// of `other`'s is before `position` and excluded by it.
    fn took_out_before(&self, position: usize, other: Option<&Described>) -> bool {
        other.is_some_and(|d| {
            let named = self.first_dynamic.get(&d.payload);
            named.is_some_and(|first| first.starts_excluded_before(position, d.allowed))
        })
    }
}

/// The payload format each format of `media` names, in the line's order: its
/// encoding (its `rtpmap`, else the RFC 3551 static assignment), else the
/// format token itself, lower-cased (a non-RTP format such as `t38` names
/// itself).
pub fn payload_formats(media: &MediaLine) -> Vec<String> {
    let table = FormatTable::of(media, &mut PayloadIds::default());
    media
        .formats
        .iter()
        .map(|f| table.encoding(f).map_or_else(|| f.to_ascii_lowercase(), str::to_string))
        .collect()
}

/// The payload format `format` of `media` names: its `rtpmap`, else the RFC
/// 3551 static assignment; `None` when neither names one.
fn payload_format(
    format: &str,
    media: &MediaLine,
    rtpmaps: &LookupMap<String, String>,
    fmtps: &LookupMap<String, String>,
) -> Option<PayloadFormat> {
    let encoding = rtpmaps
        .get(format)
        .map(|enc| canonical_rtpmap(&media.r#type, enc))
        .or_else(|| static_encoding(format).map(|enc| canonical_rtpmap(&media.r#type, enc)))?
        .to_ascii_lowercase();
    let alignment = amr_alignment(fmtps.get(format).map(String::as_str), &encoding);
    Some(PayloadFormat { encoding, alignment })
}

/// The RTP payload type `format` is: a number of at most three digits. A
/// longer spelling of one is a token like any other.
fn payload_type(format: &str) -> Option<u8> {
    let digits = format.len() <= 3 && format.bytes().all(|b| b.is_ascii_digit());
    digits.then(|| format.parse().ok()).flatten()
}

/// Whether `format` is a dynamic RTP payload type (RFC 3551 §3: 96–127).
pub(super) fn is_dynamic(format: &str) -> bool {
    payload_type(format).is_some_and(|pt| pt >= 96)
}

/// The `octet-align` mode the `fmtp` parameters of an AMR or AMR-WB format
/// state (RFC 4867 §8.1: absent is 0), or `None` for any other encoding.
fn amr_alignment(params: Option<&str>, enc: &str) -> Option<String> {
    let name = enc.split('/').next()?;
    if name != "amr" && name != "amr-wb" {
        return None;
    }
    let aligned = params.unwrap_or_default().split(';').find_map(|p| {
        let (k, v) = p.split_once('=')?;
        crate::whitespace::trim(k)
            .eq_ignore_ascii_case("octet-align")
            .then(|| crate::whitespace::trim(v).to_string())
    });
    Some(aligned.unwrap_or_else(|| "0".to_string()))
}

/// The encoding RFC 3551 §6 (tables 4 and 5) assigns a static payload type.
pub(crate) fn static_encoding(format: &str) -> Option<&'static str> {
    Some(match payload_type(format)? {
        0 => "PCMU/8000",
        3 => "GSM/8000",
        4 => "G723/8000",
        5 => "DVI4/8000",
        6 => "DVI4/16000",
        7 => "LPC/8000",
        8 => "PCMA/8000",
        9 => "G722/8000",
        10 => "L16/44100/2",
        11 => "L16/44100",
        12 => "QCELP/8000",
        13 => "CN/8000",
        14 => "MPA/90000",
        15 => "G728/8000",
        16 => "DVI4/11025",
        17 => "DVI4/22050",
        18 => "G729/8000",
        25 => "CelB/90000",
        26 => "JPEG/90000",
        28 => "nv/90000",
        31 => "H261/90000",
        32 => "MPV/90000",
        33 => "MP2T/90000",
        34 => "H263/90000",
        _ => return None,
    })
}
