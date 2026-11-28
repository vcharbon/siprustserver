//! What the writers refuse: a buffer short of the packet, whatever its
//! shortfall, and a field past what its wire form states (RFC 3550 §5.1,
//! §5.3.1, §6.4 to §6.6).

use rtp_wire::rtcp::{
    write_bye, write_cname, write_receiver_report, write_sender_report, NtpTime, ReportBlock,
    SenderInfo,
};
use rtp_wire::{Extension, PayloadType, RtpHeader, Seq, Ssrc, Timestamp, WriteError};

fn block() -> ReportBlock {
    ReportBlock {
        ssrc: Ssrc::new(1),
        fraction_lost: 0,
        cumulative_lost: 0,
        extended_highest_seq: 0,
        jitter: 0,
        last_sr: 0,
        delay_since_last_sr: 0,
    }
}

fn sender() -> SenderInfo {
    SenderInfo {
        ntp: NtpTime { seconds: 1, fraction: 2 },
        rtp_timestamp: Timestamp::new(3),
        packet_count: 4,
        octet_count: 5,
    }
}

fn header(csrcs: &[Ssrc]) -> RtpHeader<'_> {
    RtpHeader {
        marker: false,
        payload_type: PayloadType::new(0).expect("7 bits"),
        seq: Seq::new(0),
        timestamp: Timestamp::new(0),
        ssrc: Ssrc::new(0),
        csrcs,
        extension: None,
        padding: 0,
    }
}

/// Every writer, its packet's length, and a write of it into a buffer of
/// the given length.
type Writer = (&'static str, usize, Box<dyn Fn(&mut [u8]) -> Result<usize, WriteError>>);

fn writers() -> Vec<Writer> {
    vec![
        ("rtp", 19, Box::new(|b| header(&[Ssrc::new(9)]).write(&[1, 2, 3], b))),
        ("rtp-padded", 24, Box::new(|b| RtpHeader { padding: 5, ..header(&[]) }.write(&[1; 7], b))),
        ("sr", 52, Box::new(|b| write_sender_report(Ssrc::new(1), &sender(), &[block()], b))),
        ("rr", 32, Box::new(|b| write_receiver_report(Ssrc::new(1), &[block()], b))),
        ("cname", 28, Box::new(|b| write_cname(Ssrc::new(1), "user@192.0.2.1", b))),
        ("bye", 16, Box::new(|b| write_bye(&[Ssrc::new(1)], Some("done"), b))),
    ]
}

/// Each writer answers its length into a buffer that holds it exactly, and
/// refuses every shorter one, naming both lengths.
#[test]
fn every_writer_refuses_every_short_buffer() {
    for (name, needed, write) in writers() {
        let mut exact = vec![0; needed];
        assert_eq!(write(&mut exact), Ok(needed), "{name}");
        for available in 0..needed {
            let mut buf = vec![0; available];
            assert_eq!(
                write(&mut buf),
                Err(WriteError::BufferTooShort { needed, available }),
                "{name} into {available}"
            );
        }
    }
}

/// RFC 3550 §5.1: the padding after the payload, the P bit set, null
/// octets and the count of them all, itself included, last.
#[test]
fn rfc3550_5_1_padding_written_after_the_payload() {
    let fixed = [0xa0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut buf = [0xff; 32];
    let padded = RtpHeader { padding: 4, ..header(&[]) };
    assert_eq!(padded.write(&[0xd5, 0xd5], &mut buf), Ok(18));
    assert_eq!(buf[..12], fixed);
    assert_eq!(buf[12..18], [0xd5, 0xd5, 0, 0, 0, 4]);
    let one = RtpHeader { padding: 1, ..header(&[]) };
    assert_eq!(one.write(&[0xd5], &mut buf), Ok(14));
    assert_eq!(buf[..14], [&fixed[..], &[0xd5, 1]].concat()[..]);
    assert_eq!(header(&[]).write(&[0xd5], &mut buf), Ok(13));
    assert_eq!(buf[0], 0x80, "no padding, the P bit clear");
}

/// RFC 3550 §5.1: the CSRC count's 4 bits state 15 at most.
#[test]
fn sixteen_csrcs_are_refused() {
    let csrcs = [Ssrc::new(1); 16];
    let mut buf = [0; 128];
    assert_eq!(header(&csrcs).write(&[], &mut buf), Err(WriteError::TooManyCsrcs(16)));
    assert_eq!(header(&csrcs[..15]).write(&[], &mut buf), Ok(72));
}

/// RFC 3550 §5.3.1: an extension's length counts whole 32-bit words.
#[test]
fn an_extension_of_part_of_a_word_is_refused() {
    let mut h = header(&[]);
    h.extension = Some(Extension { profile: 0xbede, body: &[1, 2, 3, 4, 5] });
    let mut buf = [0; 64];
    assert_eq!(h.write(&[], &mut buf), Err(WriteError::ExtensionLength(5)));
}

/// RFC 3550 §6.4, §6.6: the 5-bit count states 31 at most.
#[test]
fn thirty_two_blocks_or_sources_are_refused() {
    let mut buf = vec![0; 2048];
    let blocks = [block(); 32];
    assert_eq!(
        write_sender_report(Ssrc::new(1), &sender(), &blocks, &mut buf),
        Err(WriteError::TooManyReportBlocks(32))
    );
    assert_eq!(
        write_receiver_report(Ssrc::new(1), &blocks, &mut buf),
        Err(WriteError::TooManyReportBlocks(32))
    );
    assert_eq!(write_receiver_report(Ssrc::new(1), &blocks[..31], &mut buf), Ok(8 + 31 * 24));
    let sources = [Ssrc::new(1); 32];
    assert_eq!(write_bye(&sources, None, &mut buf), Err(WriteError::TooManySources(32)));
    assert_eq!(write_bye(&sources[..31], None, &mut buf), Ok(4 + 31 * 4));
}

/// RFC 3550 §6.5, §6.6: a text's length octet states 255 at most.
#[test]
fn a_text_past_255_bytes_is_refused() {
    let mut buf = vec![0; 1024];
    let long = "x".repeat(256);
    assert_eq!(write_cname(Ssrc::new(1), &long, &mut buf), Err(WriteError::TextTooLong(256)));
    assert_eq!(write_bye(&[], Some(&long), &mut buf), Err(WriteError::TextTooLong(256)));
    assert_eq!(write_cname(Ssrc::new(1), &long[..255], &mut buf), Ok(268));
    assert_eq!(write_bye(&[], Some(&long[..255]), &mut buf), Ok(260));
}
