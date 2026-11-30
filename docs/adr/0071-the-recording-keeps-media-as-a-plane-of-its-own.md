# The recording keeps media as a plane of its own

**Status:** accepted.

**Owner:** the record, its hash and the stream view in `crates/rtp-trace`; the recording's
media plane in `crates/sip-net-testkit/src/media.rs`, its view in `media_view.rs` and its
diversion in `crates/sip-net-testkit/src/contracts.rs`; the ladder's media rows in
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

1. **A plane of its own, decided by the binds.** A scene binds its media endpoints (a relay's
   ports, a player's) through the recording's media view (`RecordingSignalingNetwork::media_view`,
   `Harness::media_element`, `Harness::bind_media_peer`); every other bind is a SIP bind. A
   datagram both of whose ends are media binds is media and no SIP event, whatever its content:
   `rtp_trace::Seen::of` keeps its RTP or RTCP fields when `rtp-wire` reads it, else its length
   and hash as an unreadable datagram. A datagram with a SIP bind, or an address no bind of the
   recording holds, at either end is SIP, recorded exactly as on a recording with no media view.
   A bind through the outside view (`media_view_outside`), its far end outside the recording,
   records every datagram it sends or reads as media.
   An address stays a media bind's after the bind is released, so a datagram still in flight
   from it settles on the media plane, until a SIP bind takes the address. An address that
   changes plane while a datagram to or from it is in flight (a media bind made after the send, a
   SIP bind taking a media address) splits that datagram: its send on one plane, its arrival on
   the other; nothing the network hands the recording can join them. Media goes on the
   recorder's channel `sip-net/Media`, which shares the SIP channel's sequence and clock, so one
   trace orders both planes. It never enters the SIP projection, the RFC audit or the loss watch.
2. **Nothing for a run with no media.** A SIP bind's endpoint holds no media plane: its sends,
   arrivals and reads take the path they took before the plane existed, and read no datagram's
   content for it. The media channel opens at the first media datagram; `Recorder::opened` reads
   a channel without opening one.
3. **One record per datagram.** The send records a `Sent` and holds its stamp in flight, keyed by
   source, destination and what `Seen` kept; the delivery, the loss (by either side's loss
   model) or the refusal of the same datagram records a `Settled` naming that stamp. Identical
   datagrams in flight arrive first sent, first settled; a loss or refusal decided inside a send
   settles that send, the newest in flight. The fold makes one `MediaRecord` of each
   pair, without a search; a `Settled` of no recorded send is a record of its own. The network
   hands the recording no identity per datagram, so two identical copies (same source,
   destination, header and payload) that a delay reorders swap their delivery stamps and
   instants; no other datagram is affected. A media datagram the fabric could not deliver, sent
   toward a media bind while that bind lived or no more than the grace after its release, is a
   call's last packet, not a fault: it settles as `Released` when the run settles its network,
   and the layer audit
   records no `A2_undeliverable` for it. The grace is one hop of the fabric (the BYE's hop from
   the element that released its ports to the far party, which sends until it takes the BYE)
   plus 20 ms, one packet time, for a real clock's scheduling. Each bind at an address has a
   life of its own, so a later bind at that address and its release never take an earlier
   fault in. Every other undeliverable datagram, a SIP one above all, fails the audit.
4. **The record.** Stamp and instant of the send, source, destination, fate (in flight,
   delivered with its stamp and instant, lost, refused, toward a released bind), and the
   packet: for RTP the payload type, marker, sequence number, timestamp, SSRC, payload length
   without the padding and the padding octets; for RTCP the first packet's type, the set of types (192 to 223 one bit each,
   any other as one flag), the packet count and the SSRC in the first four octets of the first
   body; for an unreadable datagram its length. The record is `Copy`, 136 bytes, and holds no
   heap data.
5. **The hash.** 64-bit FNV-1a (draft-eastlake-fnv) of the RTP payload without its padding, or of
   the whole datagram for any other. It is fixed so that a packet an element forwards unchanged
   has the same hash on both hops, in any run and in a capture. It is not a defence against a
   forged collision; nothing here needs one.
6. **The stream view.** Per flow (source, destination, SSRC) of RTP: first and last stamp and
   instant, the packets sent and how many were delivered, lost, refused, toward a released bind
   and of no fate seen,
   payload types in order of first use, and the events: start; an SSRC change when the stream
   starts after every earlier stream on its source and destination stopped (two that overlap are
   two streams, no change); a marker after the first packet; the first packet of an RFC 4733
   event, by a telephone-event payload type the reader names (the event's code is in the payload,
   which is not kept); a gap, a silence of the sender past a threshold (100 ms by default),
   measured between send instants, so a packet lost on the way makes none; stop. The view is
   read when asked, never at `finish`; a run's report reads its trace once and keeps it. The
   media rules read the trace of a run that recorded media once at `finish`, and the report
   keeps that trace (ADR-0072).
7. **The ladder and the dump.** A stream's events are media rows between the SIP rows they
   happened between, each labelled by its packet's fate, and the HTML joins one stream's rows
   with one bar beside the sender's lane. A row of no fate seen is no loss: a capture's trace
   marks no packet lost. A failure dump lists each stream and the packets sent within 100 ms of
   the instant the run failed. Both read the streams with the options the run names
   (`Harness::read_streams_with`: its telephone-event payload type, its gap). The normalized
   projection (ADR-0024 §7) drops media rows, as it drops HTTP: whether a lane's target carries
   media is a lane fact. A doc, report or dump with no media is unchanged.

## Consequences

- The relay bench's end of a recorded run of 50 sessions drops from 3.3 CPU seconds to 0.07,
  its 99 000 media records read included: finish no longer pairs or audits 400 000 SIP events
  made of media. The bench counts the SIP plane's events and the media plane's records apart.
- The recorder keeps two events per settled datagram (136 bytes each with their stamp), folded
  into one record when read. A send that never settles (toward an address no endpoint holds)
  keeps its in-flight entry until the recording is dropped.
- A test of media binds its endpoints through the media view and asserts on `RunReport::media`
  and `RunReport::streams`, not on SIP entries. A media endpoint bound as a SIP bind records
  its RTP as SIP events, as before this plane.
- A SIP test cannot change by the plane: a datagram between SIP binds is SIP whatever it reads
  as, a mutated first octet of 0x80 included.
