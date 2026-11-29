# A capture's media plane is decided by its signalling

**Status:** accepted.

**Owner:** the reader of a capture's media in `crates/sip-pcap/src/media.rs` and
`crates/sip-pcap/src/media/`: the statements in `statement.rs`, the records in `keep.rs`, the
attachment in `attach.rs`, a call's media in `call.rs`. The example is
`crates/media-anchor/tests/it/capture.rs`.

Applies ADR-0071 (the media record, the payload hash, the stream view) to a capture, and serves
ADR-0072's screening use.

## Context

`sip-pcap` read every UDP datagram of a capture, kept the SIP ones and counted the others as
`non_sip`. The media rules screen a capture's media with the same records a recorded run keeps,
and a replay needs each stream's shape, so the reader keeps RTP and RTCP as `rtp-trace` records.
A recording knows a datagram's plane from how its endpoint was bound (ADR-0071 §1); a capture
has no bind. Its only statement of where media flows is its own signalling.

## Decision

1. **Media is what the signalling states.** A datagram the SIP filter passes over is media
   when its source or its destination is an address a description of the capture states: the
   first audio stream's RTP address, or its RTCP address (the `a=rtcp`, the RTP address under
   `a=rtcp-mux`, else the port above; `sip_message::sdp_stream`). The address is media for the
   whole capture, whenever it was stated. `rtp_trace::Seen::of` keeps what `rtp-wire` reads of
   it, else its length and hash as an unreadable record. Every other datagram stays `non_sip`,
   which still counts every datagram that is not SIP.
2. **The record.** In flight. Its stamp is its position in the capture-time order of every
   datagram, so media and SIP order on one sequence; its instant is the capture time with the
   probes aligned onto one clock (`sip_pcap::align`) in milliseconds, its microseconds kept beside it
   (`CaptureMedia::at_us`). Never the payload: its length and hash only.
3. **Capture copies.** Two identical datagrams (source, destination, bytes) less than the flow
   model's dedup window apart, by any probe once aligned, are one packet the capture saw twice,
   as two SIP datagrams are. The copy is counted on its flow and not kept. A capture point that
   sees a path twice writes its copies up to tens of milliseconds apart, its SIP and its media
   alike, and no timing tells such a copy from a sender's own repeat of an identical packet:
   the repeat is read as a copy, and its count is all that is left of it.
4. **Attachment.** A flow (source, destination, SSRC) is attached to the statement of its
   destination in force at its first packet: the latest made at or before it, else the earliest
   after it. A capture's port reused by a later call attaches to the later call. When no
   description states the destination, the flow is attached to the statement of its source. It
   carries which of its addresses were stated: the source's, the destination's or both. A
   statement names its leg, its hop and its author: the caller when its own tag is the From tag
   of the initial INVITE seen at its hop, so an element that keeps the Call-ID and changes the
   tags is the caller of the hop it dials. Of the copies of one description on a proxy chain, the one in force
   is the latest before the stream: the hop where its sender learned where to send.
5. **A call's media.** The records of the flows attached to the call's legs, and the records
   of no flow (unreadable, or RTCP naming no sender) at an address a statement of those legs
   holds in force at the record's instant. Each RTP flow is read as a stream with the
   telephone-event payload type its attached description binds.

## Consequences

- A video stream, a second audio stream and a description in a multipart body are not read: their
  datagrams stay `non_sip`.
- STUN or DTLS on a stated port is an unreadable record of the call.
- The join of a call's legs is the flow model's correlation, unchanged. A B2BUA on one SIP
  address that derives the b-leg's Call-ID is joined by identity adjacency: the derived-Call-ID
  strategy asks for a shared hop, which only a loopback has.
- A capture with no description keeps no media and reads as before.
