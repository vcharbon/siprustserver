# A capture's media plane is decided by its signalling

**Status:** accepted.

**Owner:** `crates/sip-pcap/src/media.rs` and `crates/sip-pcap/src/media/` (statements,
records, attachment, a call's media, its screening in `screen.rs`, `chain.rs`, `sessions.rs`,
`pairs.rs`), over `crates/media-signalling` and `rtp_rules::Session::opening_unseen`. The example is `crates/media-anchor/tests/it/capture.rs`.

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
   RTP address of its first audio stream on a port other than 0, or its RTCP address (the `a=rtcp`, the RTP address under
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
   sees a path twice writes its copies up to tens of milliseconds apart, SIP and media alike;
   no timing tells such a copy from a sender's own repeat, which is read as a copy.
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

6. **Screening.** A call's media is screened by the media rules in their screening use
   (ADR-0072), within a capture's tolerance (`media/screen.rs`):
   - *The chain.* The hops of the call's legs where an initial INVITE was seen, in the order
     of its first one there (`media/chain.rs`); a step goes from a hop to the next.
   - *The signalling.* Each hop of the call is read into a session of its own, every message
     seen there known at its capture instant (`media/sessions.rs`). An element that relays
     the media may keep the Call-ID and the tags, so a session per Call-ID would merge its
     two sides. An exchange a hop copies from the hop it was dialled from, the latest earlier
     hop of the chain one of whose exchanges it copies (the same offer and outcome stating the
     same addresses: a proxy, each branch of one that forks, or an element that re-originates
     the call with its descriptions untouched), is that hop's exchange, read once, at the
     earliest instant the capture saw each of its messages. Copy or relay is decided per
     exchange; every other exchange stays in its hop's session. `media-signalling` holds the
     reading of offers, answers and endings for the harness and the capture.
   - *A start the capture misses.* A hop with no initial INVITE in the capture (it starts in
     mid-call, or lost the INVITE) is a session whose opening is unseen: no packet at an
     address only such sessions state is judged against the signalling before the first exchange the
     capture shows answered there, and none when there is no such exchange. Its streams say
     `start_unseen`, the call's `signalled` says `start_unseen`, and no instant is measured
     from an answer that may not be the call's (`after_answer_us` is absent).
   - *The pairs.* At each step, from each answered exchange of either hop on, the exchanges
     in force at both are compared: where the caller's side of the far hop and the callee's
     side of the near hop both state other addresses than the hop beyond, the element
     between them relays, and the address it states as the callee of the near hop is paired
     with the one it states as the caller of the far hop, RTP with RTP and RTCP with RTCP
     when distinct (`media/pairs.rs`). The first pair holds from the earlier of the
     element's two descriptions (a relay grants a session's two ports at once, and relays
     before the capture shows its second description), a later one from the description
     that changed it. A refused or unanswered offer pairs nothing. A stream is judged
     pass-through when a pair in force while it lasts names its source or destination;
     otherwise its verdict says the rule was not applied.
   - *The verdict.* A finding counts on the stream whose flow it names, else on the stream
     whose SSRC it names from the same host (its RTCP), else on no stream; a gating one
     makes the stream unfit, an advisory one fit with notes.

7. **The document.** A group of `sipflow --json` carries its call's media as `media`
   (`sip_pcap::doc::CallMediaJson`, built by `media/document.rs`): per stream its
   attachment, addresses, SSRC, counts, instants, payload types, interval figures,
   timestamp step, numbering (`rtp-wire`'s tracker: RFC 3550 A.1's restart, A.3's loss per
   numbering, so a jump is no loss), markers, telephone events, gaps of more than 200 ms,
   RTCP and verdict; per call how much of its negotiation was read, its streams by verdict
   and every kind counted. Every
   instant is in microseconds after the group's `t0_us`. A capture fact, not enrichment: a
   transformed document keeps it. No event code, duration or end bit: a record keeps no
   payload. A stream of the example takes under 800 bytes. A case's pivot reads its `media`
   off this section (`PCAP2TEST_PIVOT_V3.md` §12).
8. **Anonymisation.** Every text field of the section is classified: a stream's addresses
   are rewritten by the anonymiser's text rewrite, the one the messages' bytes go through,
   so each still names the address its description states; the kinds are vocabulary. SSRCs,
   counts and instants are kept. The document carries no payload hash, of a packet or a
   stream, before or after anonymisation: a hash names its payload to whoever holds a
   candidate (an RFC 4733 payload is four octets, so its hash gives the digit pressed), and
   neither the summary nor a replay of the stream's shape needs one.

## Consequences

- A video stream, a second audio stream and a description in a multipart body are not read: their
  datagrams stay `non_sip`.
- STUN or DTLS on a stated port is an unreadable record of the call.
- The join of a call's legs is the flow model's correlation, unchanged. A B2BUA on one SIP
  address that derives the b-leg's Call-ID is joined by identity adjacency: the derived-Call-ID
  strategy asks for a shared hop, which only a loopback has.
- A capture with no description keeps no media and reads as before.
- An element that rewrites the SSRC, the numbering or the payload, or originates its own
  RTCP, is no element that does not touch RTP: where its descriptions show it relaying,
  its copies screen as invented. The verdict states what the rules found; it does not
  guess what kind of element the capture holds.
- A capture sees no delivery: an answer holds for both ends from its capture instant, and
  no packet in is owed forwarding, so a packet an element kept is a note, never a breach.
- Screened wrong: a fork whose two branches state descriptions, and a serial retry whose
  failed branch stated one
  ([appendix](appendix/0074-a-captures-media-plane-is-decided-by-its-signalling.md)).
