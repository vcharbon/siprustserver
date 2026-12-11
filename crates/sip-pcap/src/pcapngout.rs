//! pcapng ENCODING of datagrams that each may carry a packet comment: the
//! capture a reader opens with a note on the packets that need one (a copy
//! the network held back, a duplicate), which classic pcap cannot carry.
//!
//! One little-endian section, one Ethernet interface at microsecond
//! resolution, one Enhanced Packet Block per datagram in timestamp order, the
//! frame built as [`crate::pcapout`] builds it.

use std::net::SocketAddr;

use crate::pcapout::frame;

const SHB_TYPE: u32 = 0x0a0d_0d0a;
const IDB_TYPE: u32 = 0x0000_0001;
const EPB_TYPE: u32 = 0x0000_0006;
const BYTE_ORDER_MAGIC: u32 = 0x1a2b_3c4d;
const LINKTYPE_ETHERNET: u16 = 1;
const SNAPLEN: u32 = 262_144;
/// `opt_comment`, a UTF-8 string on any block.
const OPT_COMMENT: u16 = 1;
const OPT_ENDOFOPT: u16 = 0;

/// One datagram to write: its capture time, its sockets, its exact bytes and
/// the comment its packet carries, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Annotated {
    pub ts_us: u64,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub payload: Vec<u8>,
    pub comment: Option<String>,
}

/// Encode `records` as a pcapng capture, in timestamp order, stable on ties.
/// A record whose frame cannot be built (a payload past one UDP datagram,
/// mixed address families) is an error naming it, never left out.
pub fn annotated_to_pcapng(mut records: Vec<Annotated>) -> Result<Vec<u8>, String> {
    records.sort_by_key(|r| r.ts_us);
    let mut out = Vec::new();
    block(&mut out, SHB_TYPE, &section_header());
    block(&mut out, IDB_TYPE, &interface());
    for (i, r) in records.iter().enumerate() {
        let frame = frame(r.src, r.dst, &r.payload).map_err(|e| format!("record {i}: {e}"))?;
        block(&mut out, EPB_TYPE, &enhanced_packet(r, &frame));
    }
    Ok(out)
}

/// The section header body: byte-order magic, version 1.0, an unstated length.
fn section_header() -> Vec<u8> {
    let mut b = Vec::with_capacity(16);
    b.extend_from_slice(&BYTE_ORDER_MAGIC.to_le_bytes());
    b.extend_from_slice(&1u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&(-1i64).to_le_bytes());
    b
}

/// The interface description body: Ethernet, its snap length; no option, so
/// its resolution is the default microsecond.
fn interface() -> Vec<u8> {
    let mut b = Vec::with_capacity(8);
    b.extend_from_slice(&LINKTYPE_ETHERNET.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&SNAPLEN.to_le_bytes());
    b
}

/// The enhanced packet body of `r` around `frame`, its comment as the one
/// option.
fn enhanced_packet(r: &Annotated, frame: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(20 + frame.len() + 8);
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&((r.ts_us >> 32) as u32).to_le_bytes());
    b.extend_from_slice(&(r.ts_us as u32).to_le_bytes());
    b.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    b.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    padded(&mut b, frame);
    if let Some(comment) = &r.comment {
        b.extend_from_slice(&OPT_COMMENT.to_le_bytes());
        b.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        padded(&mut b, comment.as_bytes());
        b.extend_from_slice(&OPT_ENDOFOPT.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
    }
    b
}

/// `bytes` then zeros up to the next 32-bit boundary.
fn padded(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes);
    out.resize(out.len() + (4 - bytes.len() % 4) % 4, 0);
}

/// One block: its type, its total length, its 32-bit aligned body, the total
/// length again.
fn block(out: &mut Vec<u8>, kind: u32, body: &[u8]) {
    let total = (12 + body.len()) as u32;
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(&total.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    const RAW: &[u8] = b"OPTIONS sip:b@h SIP/2.0\r\nVia: SIP/2.0/UDP a;branch=z9hG4bK1\r\nCall-ID: c1\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\nx";

    fn record(ts_us: u64, src: &str, comment: Option<&str>) -> Annotated {
        Annotated {
            ts_us,
            src: src.parse().unwrap(),
            dst: "192.0.2.2:5060".parse().unwrap(),
            payload: RAW.to_vec(),
            comment: comment.map(str::to_string),
        }
    }

    /// The comment of each enhanced packet block of `pcapng`, in block order.
    fn comments(pcapng: &[u8]) -> Vec<Option<String>> {
        let u32_at = |at: usize| u32::from_le_bytes(pcapng[at..at + 4].try_into().unwrap());
        let mut out = Vec::new();
        let mut at = 0;
        while at < pcapng.len() {
            let total = u32_at(at + 4) as usize;
            if u32_at(at) == EPB_TYPE {
                let captured = u32_at(at + 20) as usize;
                let options = at + 28 + captured.div_ceil(4) * 4;
                let comment = (options < at + total - 4).then(|| {
                    let len = u16::from_le_bytes([pcapng[options + 2], pcapng[options + 3]]);
                    let text = &pcapng[options + 4..options + 4 + usize::from(len)];
                    String::from_utf8(text.to_vec()).unwrap()
                });
                out.push(comment);
            }
            at += total;
        }
        out
    }

    /// The crate's reader takes back every datagram, its sockets, time and
    /// exact bytes, in time order; each packet carries the comment it was
    /// given and no other.
    #[test]
    fn the_reader_takes_back_each_datagram_and_each_packet_its_comment() {
        let records = vec![
            record(2_000_007, "192.0.2.1:5060", Some("held 120 ms")),
            record(1_000_000, "192.0.2.3:5070", None),
        ];
        let bytes = annotated_to_pcapng(records).expect("encodes");
        let dir = std::env::temp_dir().join(format!("pcapngout-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.pcapng");
        std::fs::write(&path, &bytes).unwrap();
        let (back, stats) = crate::read_capture_files(&[&path]).expect("reads back");
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(stats.datagrams, 2);
        let seen: Vec<(u64, String)> = back.iter().map(|d| (d.ts_us, d.src.to_string())).collect();
        assert_eq!(
            seen,
            [(1_000_000, "192.0.2.3:5070".to_string()), (2_000_007, "192.0.2.1:5060".to_string())]
        );
        assert!(back.iter().all(|d| d.payload == RAW));
        assert_eq!(comments(&bytes), [None, Some("held 120 ms".to_string())]);
    }

    #[test]
    fn a_record_whose_frame_cannot_be_built_is_refused_by_index() {
        let mut mixed = record(0, "[2001:db8::1]:5060", None);
        mixed.dst = "192.0.2.2:5060".parse().unwrap();
        let err = annotated_to_pcapng(vec![record(1, "192.0.2.1:5060", None), mixed])
            .expect_err("refused");
        assert!(err.starts_with("record 0:") && err.contains("mixed"), "{err}");
    }
}
