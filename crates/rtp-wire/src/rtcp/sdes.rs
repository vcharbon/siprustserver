//! The source description packet (RFC 3550 §6.5): chunks, each an SSRC
//! and its list of items, the list ended by a null octet and padded with
//! null octets to the next 32-bit boundary; after the last chunk, null
//! octets only to the end of the body.

use crate::cursor::Reader;
use crate::ids::Ssrc;
use crate::rtcp::{packet_type, RtcpError, MAX_COUNT};

/// The type of an SDES item (RFC 3550 §6.5.1 to §6.5.8, §12.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SdesItemKind {
    Cname,
    Name,
    Email,
    Phone,
    Location,
    Tool,
    Note,
    /// A private extension (§6.5.8): its value holds the prefix length, the
    /// prefix and the value.
    Private,
    /// A type RFC 3550 does not define, `9..=255`.
    Other(u8),
}

impl SdesItemKind {
    const fn of(code: u8) -> Self {
        match code {
            1 => Self::Cname,
            2 => Self::Name,
            3 => Self::Email,
            4 => Self::Phone,
            5 => Self::Location,
            6 => Self::Tool,
            7 => Self::Note,
            8 => Self::Private,
            other => Self::Other(other),
        }
    }

    /// The item type's code on the wire (§12.2): 1 to 8, or the code an
    /// [`Other`](Self::Other) holds.
    pub const fn code(self) -> u8 {
        match self {
            Self::Cname => 1,
            Self::Name => 2,
            Self::Email => 3,
            Self::Phone => 4,
            Self::Location => 5,
            Self::Tool => 6,
            Self::Note => 7,
            Self::Private => 8,
            Self::Other(code) => code,
        }
    }
}

/// One SDES item: its type and its value as received, text a sender
/// encodes in UTF-8 (§6.5); this view does not check it, its caller does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdesItem<'a> {
    pub kind: SdesItemKind,
    pub value: &'a [u8],
}

/// One chunk of an SDES packet: the source and its items.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdesChunk<'a> {
    ssrc: Ssrc,
    items: &'a [u8],
}

impl<'a> SdesChunk<'a> {
    pub const fn ssrc(&self) -> Ssrc {
        self.ssrc
    }

    /// The items, in order, the null item that ends the list left out.
    pub fn items(&self) -> impl Iterator<Item = SdesItem<'a>> + 'a {
        (0..self.items.len()).scan(Reader::new(self.items), |r, _| read_item(r).ok())
    }

    /// The value of the chunk's first CNAME item (§6.5.1).
    pub fn cname(&self) -> Option<&'a [u8]> {
        self.items().find(|i| i.kind == SdesItemKind::Cname).map(|i| i.value)
    }
}

/// The body of an SDES packet, borrowed: as many chunks as its source count
/// states, each read once already.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceDescription<'a> {
    count: u8,
    body: &'a [u8],
}

impl<'a> SourceDescription<'a> {
    /// The chunks, in order.
    pub fn chunks(&self) -> impl Iterator<Item = SdesChunk<'a>> + 'a {
        (0..MAX_COUNT).take(usize::from(self.count)).scan(self.body, |rest, _| {
            let (chunk, tail) = split_chunk(rest).ok()?;
            *rest = tail;
            Some(chunk)
        })
    }
}

/// The SDES body `body` with `count` chunks, each of them read, and null
/// octets only after the last.
pub(crate) fn source_description(
    count: u8,
    body: &[u8],
) -> Result<SourceDescription<'_>, RtcpError> {
    let mut rest = body;
    for _ in (0..MAX_COUNT).take(usize::from(count)) {
        let (_, tail) = split_chunk(rest)?;
        rest = tail;
    }
    if !Reader::new(rest).null_to_end() {
        return Err(RtcpError::TrailingBytes {
            packet_type: packet_type::SDES,
            available: rest.len(),
        });
    }
    Ok(SourceDescription { count, body })
}

/// The chunk at the front of `rest`, and the bytes after its padding.
fn split_chunk(rest: &[u8]) -> Result<(SdesChunk<'_>, &[u8]), RtcpError> {
    let mut r = Reader::new(rest);
    let ssrc = r.u32().ok_or(RtcpError::SdesChunkPastEnd { available: rest.len() })?;
    let list = r;
    skip_items(&mut r)?;
    let items = r.since(list);
    r.u8().ok_or(RtcpError::SdesUnterminated)?;
    let read = rest.len().saturating_sub(r.len());
    let padding = r.take(padding_after(read)).ok_or(RtcpError::SdesUnterminated)?;
    if !Reader::new(padding).null_to_end() {
        return Err(RtcpError::SdesPaddingNotNull);
    }
    Ok((SdesChunk { ssrc: Ssrc::new(ssrc), items }, r.rest()))
}

/// The null octets that take `read` bytes to the next 32-bit boundary.
const fn padding_after(read: usize) -> usize {
    match read % 4 {
        0 => 0,
        1 => 3,
        2 => 2,
        _ => 1,
    }
}

/// `r` moved past the items up to the null octet that ends the list.
fn skip_items(r: &mut Reader<'_>) -> Result<(), RtcpError> {
    for _ in 0..r.len() {
        match r.peek() {
            None => return Err(RtcpError::SdesUnterminated),
            Some(0) => return Ok(()),
            Some(_) => {
                read_item(r)?;
            }
        }
    }
    Err(RtcpError::SdesUnterminated)
}

/// The item at the front of `r`, its type not null.
fn read_item<'a>(r: &mut Reader<'a>) -> Result<SdesItem<'a>, RtcpError> {
    let [code, length] = r.array().ok_or(RtcpError::SdesUnterminated)?;
    let value = r
        .take(usize::from(length))
        .ok_or(RtcpError::SdesItemPastEnd { length, available: r.len() })?;
    Ok(SdesItem { kind: SdesItemKind::of(code), value })
}
