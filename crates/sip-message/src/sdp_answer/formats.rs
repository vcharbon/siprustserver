//! Payload-format matching between two media lines (RFC 3264 §6.1): which
//! format of one line is the same payload format as a format of the other.

use lookup_map::LookupMap;

use super::exclusion::{mode_set, Allowed};
use crate::sdp_doc::{canonical_rtpmap, extract_fmtps, extract_rtpmaps, repeated_fmtps, MediaLine};

/// The payload format a format of a media line names: its encoding, lower-cased
/// and canonical (RFC 4566 §6), and for AMR / AMR-WB the `octet-align` mode,
/// which makes two formats of one encoding distinct payload formats (RFC 4867).
#[derive(Clone, PartialEq, Eq, Hash)]
struct PayloadFormat {
    encoding: String,
    alignment: Option<String>,
}

/// One format as its line describes it.
struct Described {
    payload: PayloadFormat,
    allowed: Allowed,
    /// The `mode-set` an AMR or AMR-WB format states.
    mode_set: Option<String>,
}

/// The formats of one line naming one payload format, by the first position
/// allowing each configuration: at most one entry per bit of [`Allowed`],
/// whatever the number of formats.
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
    /// The first formats naming each payload format.
    first: LookupMap<PayloadFormat, FirstAllowing>,
    /// The first dynamic formats naming each payload format.
    first_dynamic: LookupMap<PayloadFormat, FirstAllowing>,
    /// The first position of each static format.
    first_static: LookupMap<&'a str, usize>,
}

impl<'a> FormatTable<'a> {
    pub(super) fn of(media: &'a MediaLine) -> Self {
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
                let described = if repeated.contains(format) {
                    Described { payload, allowed: Allowed::ALL, mode_set: None }
                } else {
                    Described {
                        allowed: Allowed::by(&payload.encoding, params),
                        mode_set: mode_set(&payload.encoding, params).map(str::to_string),
                        payload,
                    }
                };
                table.described.insert(format, described);
            }
            let Some(Described { payload, allowed, .. }) = table.described.get(format) else {
                continue;
            };
            let first = table.first.entry(payload.clone());
            first.or_insert_with(FirstAllowing::new).add(*allowed, i);
            if is_dynamic(format) {
                let first = table.first_dynamic.entry(payload.clone());
                first.or_insert_with(FirstAllowing::new).add(*allowed, i);
            }
        }
        table
    }

    /// The encoding `format` names on this line, if any.
    pub(super) fn encoding(&self, format: &str) -> Option<&str> {
        self.described.get(format).map(|d| d.payload.encoding.as_str())
    }

    /// The `mode-set` the AMR or AMR-WB format `format` states on this line.
    pub(super) fn mode_set(&self, format: &str) -> Option<&str> {
        self.described.get(format)?.mode_set.as_deref()
    }

    /// The format of this line that is the same payload format as `format` of
    /// `from`: a dynamic format on either side matches the first naming its
    /// payload format that it does not exclude ([`Allowed`]), two static
    /// formats match by number.
    pub(super) fn counterpart(&self, format: &str, from: &FormatTable) -> Option<String> {
        let described = from.described.get(format);
        let among = |first: &LookupMap<PayloadFormat, FirstAllowing>| {
            described.and_then(|d| first.get(&d.payload)?.meeting(d.allowed))
        };
        let at = if is_dynamic(format) {
            among(&self.first)
        } else {
            let same = self.first_static.get(format).copied();
            among(&self.first_dynamic).into_iter().chain(same).min()
        };
        at.and_then(|i| self.media.formats.get(i)).cloned()
    }
}

/// The payload format each format of `media` names, in the line's order: its
/// encoding (its `rtpmap`, else the RFC 3551 static assignment), else the
/// format token itself, lower-cased (a non-RTP format such as `t38` names
/// itself).
pub fn payload_formats(media: &MediaLine) -> Vec<String> {
    let table = FormatTable::of(media);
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

/// Whether `format` is a dynamic RTP payload type (RFC 3551 §3: 96–127).
pub(super) fn is_dynamic(format: &str) -> bool {
    format.parse::<u8>().is_ok_and(|pt| pt >= 96)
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
fn static_encoding(format: &str) -> Option<&'static str> {
    Some(match format.parse::<u8>().ok()? {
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
