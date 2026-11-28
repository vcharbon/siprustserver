# The media rules gate a run and screen a capture

**Status:** accepted.

**Owner:** the rules in `crates/rtp-rules`; the descriptions a run's SIP states in
`crates/sip-message/src/sdp_stream.rs`; the gate at `finish` in
`crates/scenario-harness/src/agent/media_gate.rs` and `media_signalling.rs`.

## Context

A test that sends media asserted what its parties heard and what the relay counted. Nothing
checked the packets themselves: their numbering, their timing, the addresses and payload types
the signalling negotiated, what a hold closed, what came after the call. The same checks decide
whether a capture is fit to replay. The SIP rules (`rfc-rules`) read SIP alone, and their
findings carry what SIP has (a CSeq, a message's position).

## Decision

1. **One pure crate, two uses.** `rtp-rules` reads `rtp-trace` records, fed in stamp order to an
   incremental checker that keeps per flow and per path what its rules need. Screening a capture
   gives each stream a fitness (fit, fit with notes, unfit) and fails nothing. Asserting a test
   fails it on a gating finding.
2. **A finding is one kind on one flow.** It names its rule (a `media-` token), its kind, its
   level, its flow, the stamp and instant of its first packet and a short fact; later packets of
   the same kind on the same flow are counted, not repeated.
3. **Levels follow the reference.** An RFC MUST gates, a SHOULD is a note: the marker at a
   talkspurt (RFC 3551 §4.1) and the three sends of an event's final packet (RFC 4733 §2.5.1.4)
   are notes; an event's marker (§2.5.1.2) gates. An SSRC change is a note in both uses (RFC 3550
   §8). A kind the network before a capture point causes (a gap, a reordering, a copy, jitter) is
   a note when screening and gates a test, where every hop is recorded; a gap the trace explains
   (the numbers recorded lost or refused on an earlier hop) is a note in both. The rules no RFC
   states are this project's and say so: media only between the addresses one session's two
   parties stated, none on a direction a hold closed (RFC 3264 §8.4 states no MUST NOT, and RTCP
   is exempt, §5.1), none before a description stated its addresses or after the session ended
   past a grace.
4. **The signalling is an input.** The crate reads no SIP or SDP: a caller states each session's
   descriptions (the author's signalling address, sent and delivered instants, RTP and RTCP
   addresses, direction, payload types) and its end. The harness reads them off its recorded SIP:
   one session per Call-ID, the first audio stream of each SDP body, the end at the delivery of
   the first BYE or of an INVITE's failure before any 2xx. A sender's own description binds it from
   its send; its peer's binds it from its delivery. An address a party stated stays its own until
   the session ends (RFC 3264 §8.3.1 asks the old one heard until media arrives on the new). A
   trace with no signalling runs no rule against it.
5. **The gate is the RFC audit's.** At `finish`, a run that recorded media is checked once, exact
   on the paused clock (`Harness::media_tolerance` for another); each finding becomes an
   `RfcFinding` charged to the packet's source and goes through the same waivers, so
   `WaiverScope::rule(token).on_party(name)` covers it and a waiver that covers nothing still fails
   `finish`. A run with no media plane reads no SIP for it. The report keeps every media finding
   (`RunReport::media_findings`) and the trace, and its doc lists them beside the SIP findings.
6. **Instants are whole milliseconds.** The timestamp step is compared with the send interval
   within the tolerance plus the millisecond a trace's instants are rounded to.
7. **An element that does not touch RTP passes packets through.** The caller names the element's
   addresses; the harness names each bind made through `Harness::media_network` (a relay's ports),
   never a party's `bind_media_peer`. Each packet out of an element must equal, in every field a
   record keeps (its payload's hash and length included), a packet in that reached the element no
   later, and leave it within the delay bound. One equal to none in is invented, one numbered as a
   packet in still waiting but unlike it altered; both gate, as does a late one. A packet in still
   waiting 2 s past the bound, or at the trace's end, was not forwarded: a note, since an element
   may drop by its own rules (a strict source). Per hop in, the report counts what was sent, lost or
   refused before the element, forwarded and not forwarded (`RunReport::media_forwarding`).
8. **Events as far as a record reads them.** A record keeps no payload, so an event's duration and
   end bit are not read: its packets are those of one timestamp, its first must carry the marker
   (a long event's next segment, at the previous timestamp plus 65535, must not), and its final
   packet is the run of equal payload hashes that ends it. Reading the duration and the end bit
   would need the payload's first four octets in every RTP record, the recorder not knowing which
   payload type carries events.

## Consequences

- A media scene's simulated party that breaks a rule on purpose waives it on that party, as a SIP
  fixture does. A finding charged to an address no lane names (a relay's port) cannot be waived
  by party.
- The Drop backstop does not run the media rules: a run that never reaches `finish` is gated by
  its SIP rules alone.
- A finding on a relay's copy of a party's packet is charged to the relay's port, which no lane
  names: the in-flow rules judge each hop on its own, so a party's breach shows once on its hop
  in and again on the copy out.
- A rejected re-offer still moves its author's direction and payload types: the harness does not
  pair an offer with its answer.
