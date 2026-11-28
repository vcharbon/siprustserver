# The recording keeps media as a plane of its own

**Status:** accepted.

**Owner:** the record, its hash and the stream view in `crates/rtp-trace`; the recording's
media plane in `crates/sip-net-testkit/src/media.rs` and its diversion in
`crates/sip-net-testkit/src/contracts.rs`; the ladder's media rows in
`crates/scenario-harness/src/report/media.rs` and `crates/seq-report/src/media.rs`; the failure
dump's media section in `crates/scenario-harness/src/agent/media_dump.rs`.

## Context

RTP and RTCP that tests send on the recorded simulated fabric were recorded as SIP events: a
`SendCalled`, a `SendResult`, a `RecvItem` and a `RecvConsumed` per datagram, each with a copy of
the bytes, the lenient SIP parse run on each arrival, and one ladder row per packet. Ten seconds
of one call at 50 packets a second each way, through a relay, are 4 000 datagrams: the ladder is
unreadable, the SIP projection and the audit walk every packet, and a payload copy is kept for
each. Rules that judge media (a stream inside a flow, a packet out of an element against the
packet in) need the header fields and a way to compare payloads, not the payload itself, and the
same rules screen a capture, so what they read cannot be a harness type.

## Decision

1. **A plane of its own.** A datagram that `rtp_trace::Seen::read` reads as RTP or RTCP becomes
   media and no SIP event: RTP when `rtp_wire::demux` says RTP and `RtpPacket::parse` reads it,
   RTCP when `demux` says RTCP and `rtcp::packets` walks it to its end with one packet at least.
   Any other datagram is recorded as SIP, as before. Media goes on the recorder's channel
   `sip-net/Media`, which shares the SIP channel's sequence and clock, so one trace orders both
   planes. It never enters the SIP projection, the RFC audit or the loss watch.
2. **Nothing for a run with no media.** The media channel opens at the first media datagram;
   `Recorder::opened` reads a channel without opening one. The test for a datagram is two octets
   read and, for a version-2 first octet only, a header parse that allocates nothing.
3. **One record per datagram.** The send records a `Sent` and holds its stamp in flight, keyed by
   source, destination and what `Seen` kept; the delivery, the loss (by either side's loss
   model) or the refusal of the same datagram records a `Settled` naming that stamp. Identical
   datagrams in flight arrive first sent, first settled; a loss or refusal decided inside a send
   settles that send, the newest in flight. The fold makes one `MediaRecord` of each
   pair, without a search; a `Settled` of no recorded send is a record of its own.
4. **The record.** Stamp and instant of the send, source, destination, fate (in flight,
   delivered with its stamp and instant, lost, refused), and the packet: for RTP the payload
   type, marker, sequence number, timestamp, SSRC, payload length without the padding and the
   padding octets; for RTCP the first packet's type, the set of types (192 to 223 one bit each,
   any other as one flag), the packet count and the SSRC in the first four octets of the first
   body. The record is `Copy`, 136 bytes, and holds no heap data.
5. **The hash.** 64-bit FNV-1a (draft-eastlake-fnv) of the RTP payload without its padding, or of
   the whole RTCP datagram. It is fixed so that a packet an element forwards unchanged has the
   same hash on both hops, in any run and in a capture. It is not a defence against a forged
   collision; nothing here needs one.
6. **The stream view.** Per flow (source, destination, SSRC) of RTP: first and last stamp and
   instant, packets sent and lost, payload types in order of first use, and the events: start;
   an SSRC change when the SSRC is new on its source and destination; a marker after the first
   packet; the first packet of an RFC 4733 event, by a telephone-event payload type the reader
   names (the event's code is in the payload, which is not kept); a gap past a threshold (100 ms
   by default); stop. The view is read when asked, never at `finish`.
7. **The ladder and the dump.** A stream's events are media rows between the SIP rows they
   happened between, and the HTML joins one stream's rows with one bar beside the sender's lane.
   A failure dump lists each stream and the packets sent within 100 ms of the instant the run
   failed. The normalized projection (ADR-0024 §7) drops media rows, as it drops HTTP: whether a
   lane's target carries media is a lane fact. A doc, report or dump with no media is unchanged.

## Consequences

- The relay bench's end of a recorded run of 50 sessions drops from 3.3 CPU seconds to 0.07,
  its 99 000 media records read included: finish no longer pairs or audits 400 000 SIP events
  made of media. The bench counts the SIP plane's events and the media plane's records apart.
- The recorder keeps two events per settled datagram (136 bytes each with their stamp), folded
  into one record when read. A send that never settles (toward an address no endpoint holds)
  keeps its in-flight entry until the recording is dropped.
- A test of media asserts on `RunReport::media` and `RunReport::streams`, not on SIP entries.
- A binary datagram that reads as RTP is media, whatever a test meant it to be.
