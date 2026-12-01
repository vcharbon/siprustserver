# ADR-0072 appendix: where the two adapters differ, and what reads each difference

This is the evidence behind [ADR-0072](../0072-an-adapter-judges-at-its-vantage.md), §1 and §2
read from the code, §3 measured on a census.

## 1. Relayed findings

| | Live | Capture |
|---|---|---|
| `Finding::relayed` (set by the rules on wire evidence: `rules/cseq.rs` `relayed()`; `rules/ack.rs`, `unacked-2xx-not-cleared` where the view holds an earlier 2xx of the dialog; `rules/cancel.rs`, a forwarded 2xx and a compliant `relays_far_answer`; `rules/capability.rs`; `rules/offer_answer/revision.rs` `inherited_gap`; the prack family) | dropped before the occasion is noted (`wire_adapter/vantage.rs` `at_vantage`) | copied to `Hit::relayed` (`sip-pcap/src/rfc/mod.rs` `Site::hit`), counted in the occasions (`rfc/adapter.rs`) and in the census's `relayed` tally (`rfc/census.rs`, "originated N / relayed onward M"); `sipflow` prints it |
| Relay-lane skip | `rfc_audit/relay_lanes.rs`, named by the rows that judge what a lane authored (`wire_adapter/{ack,cancel,capability,dialog,final_response,offer_answer,prack,proxy,wellformed}.rs`) | none: every rule on every leg, only the `one_message` rules on a leg with `opening_request_set_aside` (`rfc/adapter.rs`); `roles_of_group` labels endpoints only |
| Relayed onward (cross-leg pairing of a `RELAYABLE` rule's hits) | none | `rfc/relay.rs` `link`; sets `relays` and `relayed` on the copy |

The census's "relayed onward M" counts every `relayed` hit, a rule's own §1 flag and the §3
pairing's alike.

What a live view can carry: each bind's view holds what that bind sent and took. The CSeq family
states it for a send-only party: "the live audit judges each bind's view alone, which never
carries the request on its way into the forwarder, so relay attribution applies to capture
views" (`rules/cseq.rs`). A one-socket forwarder's bind both takes and sends the request
(`relay_lanes.rs`), and its view carries both.

### The replay chain, where one call meets both adapters

1. The census hits become the document's statements (`ts/pipeline/src/captured.ts`). Every hit
   charged to a scripted party is stated, `relayed` or not; the hit's flag is never read. A hit
   on a hop the case does not carry is stated on the carried hop's copy of its anchor
   (`carriedCopy`: the same message by `sameMessage`, its start line's kind, CSeq, dialog tags
   and body), charging the party on the same side; `state()` keeps one entry per rule, step and
   emitter. A hit on the platform's side is stated only as a `sut` entry that `relays` a
   party's stated hit, and only for a relayed-onward pair.
2. The run is audited by the live adapter (`pivot-replay/src/hosted.rs` `audit`).
3. `pivot-replay/src/cancellation.rs` matches findings to statements on the same transaction:
   - a scripted party's finding the document states is cancelled; unstated, it is a source
     fault, which is information and never fails the audit (`pivot-schema/src/bundle/rfc.rs`,
     `a_source_fault_is_information_and_never_fails_the_audit`), though it stays in `rfc.json`;
   - a party statement the run never reproduces is recorded only
     (`pivot-schema/src/bundle/verdict.rs` `note_violation`);
   - the SUT's finding is cancelled only by a `sut` entry that `relays` a party's entry, and
     only where the run holds that party's finding of the rule, cancelled
     (`pivot-replay/src/audit.rs`, `breaches_stated_by_their_party`); otherwise it gates.

What each policy carries in that chain:

- The SUT's relayed copy of a peer's violation never reaches the live findings, so nothing has
  to cancel it. Kept live, it would gate wherever the census has no relayed-onward pair for it.
- A send-only scripted party that plays the forwarding element is charged live as the
  originator. Where the originator's hop is not carried, the originator's own unflagged hit is
  stated on the carried copy, charging that party (step 1, pinned by `captured.test.ts`, "is
  stated on the carried hop's copy of its anchor"), so dropping the party's relayed hit still
  leaves the statement that cancels its live finding. The kept hit is the only statement where
  `sameMessage` fails: the forwarder changed the body or the tags.
- Dropped from the capture, the census bytes change (hits, the relayed count, the located
  hits) whatever the replay reads.
- The two populations differ: live occasions leave the relayed ones out, census occasions count
  them.

## 2. The repeat mark

| # | Difference | Live (`sip-net-testkit/src/repeat.rs`; arrivals stamped at recording in `contracts.rs` and `wire_stamp.rs`, sends at projection in per-bind send tables in `wire_adapter/view.rs`) | Capture (`sip-pcap/src/callfacts.rs` `mark_repeats`, shared with the extractor's `retransmits` collapse, `PCAP2TEST_PIVOT_V3.md` §6.9) | Why per vantage |
|---|---|---|---|---|
| D1 | Time bound | none: `RepeatTables` holds no time | 32 s (`REPEAT_ENVELOPE_US`) from the earliest identical copy, a constant rather than the run's 64·T1 | live answers what the absorption seam's byte test absorbs; the seam's §17.2.3 path for a non-INVITE copy runs on Timer J (`scenario-harness/src/absorption/answered.rs`) and absorbs by branch, sent-by and method whatever the bytes (`absorption/mod.rs`), which the audit mark does not follow; capture asks whether a timer re-sent it |
| D2 | Which 1xx | none ("a second 180 is ring again") | 100 Trying and a reliable 1xx (`RSeq`); never an unreliable 1xx (`retransmits_on_a_timer`) | a 1xx retransmission is the TU's to discard (RFC 3262 §4); capture asks for the same datagram on a timer |
| D3 | Key | per bind: Call-ID, branch, method; plus CSeq number and status for a final; no source address, and the send tables no destination | same source and destination on one leg; request: method and CSeq number; response: status, CSeq, branch, `RSeq` | §17.1.3 and §17.2.3 match by branch; a capture leg spans hops, where the same bytes are the forwarded copy |
| D3b | A, B, A under one key | the table keeps every distinct image, so the third copy repeats the first | any earlier identical copy, so the third is marked | equivalent within 32 s; past it, D1 |
| D4 | No magic-cookie branch | never a repeat, except an unreadable request, which repeats a byte-identical one on the bind whatever its branch (`view.rs` `unread`) | no branch requirement | follows the §17 transaction key; RFC 2543 peers are not modelled live |
| D5 | First copy lost | an arrival's mark stands only where the view holds its chain's first copy; the first copy the view holds is new (`view.rs` `held_chains`) | the same: an uncaptured copy is absent | equivalent |

`rung-byte-identical` (`rules/retransmit.rs`) reads neither mark: it keys an identity (emitter,
destination, hop, Call-ID, branch, CSeq, status, To tag, `RSeq`) within 64·T1 of the first copy
and never counts an unreliable 1xx, the 100 Trying included.

### What reads each difference

- D2 is inert for the readings that judge each `RSeq` once, from its first emission
  (`rules/prack/offer.rs`, the `owed` ledger of `rules/prack/reading.rs`), for
  `no-overlapping-reliable-provisionals`, which skips every `RSeq` already sent, and for
  `no-1xx-after-final`, which dedupes by transaction, status and To tag
  (`rules/final_response.rs`). It differs for the readings of the `emitted` and `taken` lists,
  to which `rules/prack/reading.rs` pushes every fresh reliable 1xx. A UAS that sends a
  reliable 183 with `RSeq` 1 at t=0, `RSeq` 2 at t=1 s, and the `RSeq` 1 bytes again at t=2 s
  (a re-send RFC 3262 §3 does not expect after `RSeq` 2): live, the third copy is fresh and
  `non-contiguous-rseq` (`rules/prack/sequence.rs`) reads it as a step from 2, `RseqGap { rseq:
  1, prior_rseq: 2 }`, Violated; the capture marks it a repeat and finds nothing. On the UAC side,
  `rules/prack/acknowledgement.rs` `rseq_order` reads the same live copy as an out-of-order
  arrival.
- D1 can flip a rule that skips repeats only where identical bytes under one key come back past
  32 s: a request re-sent past Timer B or F, a 2xx re-sent past 64·T1. The readers include, for
  example, `rules/branch.rs`, `wellformed.rs`, `correlation/`, `sides.rs`,
  `rules/ack/reading.rs` (whose UAS half opens a clear-it obligation on each fresh 2xx) and
  `rules/final_response.rs`.
- D3 can flip on failover: a backup re-sending a replicated retained emission from another
  address is a repeat in the taker's live view and fresh in a capture.
- D3b flips nothing: both marks read the third copy of interleaved forked-2xx retransmissions
  as a repeat of the first. Live, `rules/ack/reading.rs` then charges the missing ACK of each
  fork, and the absorption seam re-sends the cached ACK for a third copy of a 2xx its core
  ACKed (RFC 3261 §13.2.2.4) and absorbs a third non-2xx or request copy.
- No flip is shown on a real call.

## 3. What a capture relay skip would drop

Measured on a 10,743-document census. A relay is an endpoint that both took and sent one
dialog's establishing INVITE on one leg; a hit counts where the lane each live row reports from
is one (the emitter's, the taker's, or both ends for an either-end row).

- The 36 rules with a live relay skip carry 131,775 hits. A skip per leg would drop 515.
- 308 are at a B2BUA that keeps Call-ID and tags (its INVITE carries only its own Via). 183 are
  its own: `sdp-origin-continuity` 120, `mid-dialog-uri` 62, `direction-pair-valid` 1. 125 are
  `allow-supported-on-invite` hits it takes, charged to their sender.
- 207 are at a proxy (its INVITE keeps the received top Via, RFC 3261 §16.6 step 8). 198 are
  `allow-supported-on-invite`, a taker row: the skip would drop the far UAS's bare 2xx where
  the proxy takes it and keep the copy the proxy forwards. 8 are `reliable-needs-client-opt-in`
  hits on a `Supported` header split over two header lines, of which `offers_100rel`
  (`rules/prack/reading.rs`) reads the first. One is a forwarded behaviour charged to the hop.
- The counts are lower bounds. Live classifies a whole lane, relay in any dialog: per call group
  the same rows drop 656, per capture document 38,868. A proxy with two addresses escapes the
  address match.
