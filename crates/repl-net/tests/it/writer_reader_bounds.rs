//! No frame the sending end lets out is one the reading end cuts the stream on:
//! over a real connection, a call's fields at each width msgpack states a
//! length in, and a frame at the cap, are read as sent; one past the cap is
//! refused unsent and the stream carries the next.

use std::net::SocketAddr;
use std::sync::Arc;

use repl_net::transport::{
    RealReplicationNetwork, ReplicationConnection, ReplicationNetwork, SendError,
};
use repl_net::{encode_frame, Frame, Op, Partition, Watermark, MAX_FRAME_LEN};

/// The lengths each side of a change of the length's own width: a `str` below
/// 32 bytes, 8, 16 and 32 bits, a `bin` from 8 bits, an array below 16 items.
const WIDTHS: [usize; 9] = [0, 15, 16, 31, 32, 255, 256, 65_535, 65_536];

/// What a call sets in a frame, each of so many bytes or items.
struct Sizes {
    call_ref: usize,
    indexes: usize,
    index: usize,
    body: usize,
    incarnation: usize,
}

const SMALL: Sizes = Sizes { call_ref: 1, indexes: 1, index: 1, body: 1, incarnation: 1 };

/// The `Put` of a call of these `sizes`, its integers at their widest, its text
/// not ASCII where it fits.
fn put(sizes: &Sizes) -> Frame {
    let text = |bytes: usize| format!("{}{}", "é".repeat(bytes / 2), "a".repeat(bytes % 2));
    Frame::Data {
        at: Watermark::new(u64::MAX, u64::MAX),
        op: Op::Put,
        partition: Partition::Bak,
        call_ref: text(sizes.call_ref),
        call_gen: i64::MIN,
        call_bgen: i64::MAX,
        body_ttl_ms: i64::MIN,
        origin_now_ms: i64::MAX,
        indexes: vec![text(sizes.index); sizes.indexes],
        body: Some(Arc::from(vec![0xff; sizes.body])),
        answered: true,
        incarnation: Some(text(sizes.incarnation)),
        discharged: true,
    }
}

/// The `Put` whose payload is `len` bytes, most of them its body.
fn put_of(len: usize) -> Frame {
    let body = 1 << 20;
    let around = encode_frame(&put(&Sizes { body, ..SMALL })).unwrap().len() - body;
    let frame = put(&Sizes { body: len - around, ..SMALL });
    assert_eq!(encode_frame(&frame).unwrap().len(), len);
    frame
}

async fn connected() -> (Box<dyn ReplicationConnection>, Box<dyn ReplicationConnection>) {
    let net = RealReplicationNetwork::new();
    let listener = net.listen(SocketAddr::from(([127, 0, 0, 1], 0))).await.unwrap();
    let (writer, reader) = tokio::join!(net.connect(listener.local_addr()), listener.accept());
    (writer.unwrap(), reader.unwrap())
}

#[tokio::test]
async fn the_reader_reads_every_frame_the_writer_sends() {
    let (writer, reader) = connected().await;
    let mut frames = Vec::new();
    for n in WIDTHS {
        frames.push(put(&Sizes { call_ref: n, ..SMALL }));
        frames.push(put(&Sizes { indexes: n, ..SMALL }));
        frames.push(put(&Sizes { index: n, ..SMALL }));
        frames.push(put(&Sizes { body: n, ..SMALL }));
        frames.push(put(&Sizes { incarnation: n, ..SMALL }));
    }
    frames.push(put_of(MAX_FRAME_LEN as usize));
    for (nth, frame) in frames.into_iter().enumerate() {
        let (sent, read) = tokio::join!(writer.send(frame.clone()), reader.recv());
        assert!(sent.is_ok(), "frame {nth}: {sent:?}");
        assert!(read == Some(frame), "frame {nth} is read as sent");
    }
    let refused = writer.send(put_of(MAX_FRAME_LEN as usize + 1)).await;
    assert!(matches!(refused, Err(SendError::Unencodable(_))), "{refused:?}");
    let (sent, read) = tokio::join!(writer.send(put(&SMALL)), reader.recv());
    assert!(sent.is_ok() && read == Some(put(&SMALL)), "the stream goes on");
}
