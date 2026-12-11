# An adapter judges at its vantage

**Status:** accepted.

**Owner:** `crates/sip-net-testkit/src/rfc_audit/wire_adapter/vantage.rs` (the live relayed
drop), `crates/sip-net-testkit/src/rfc_audit/relay_lanes.rs` (the live relay-lane skip),
`crates/sip-net-testkit/src/repeat.rs` (the live repeat mark), `crates/sip-pcap/src/rfc/`
`mod.rs`, `adapter.rs`, `relay.rs` and `census.rs` (the capture's relayed findings),
`crates/sip-pcap/src/callfacts.rs` (the capture repeat mark), the `Msg::repeat` contract in
`crates/rfc-rules/src/wire.rs`. The evidence, per difference, is in the
[appendix](appendix/0072-an-adapter-judges-at-its-vantage.md).

Amends nothing. It states the observation policy ADR-0071 §1 leaves to each adapter.

## Context

A rule is written once and read by two adapters: the capture census and the live recorded-trace
audit. They read one call differently in two places, and no decision said why: what each does
with a finding a rule marks `relayed`, and what each marks as a repeat. The `wire.rs` contract
stated one 64·T1 envelope for both repeat marks; the live mark applies none.

## Decision

### 1. A relayed finding: dropped live, kept in the capture

A rule marks a finding `relayed` where the view shows the emitter forwarded the behaviour rather
than originating it, each family on its own evidence (appendix §1): the same request from an
emitter nearer its origin (`cseq`), a bare 2xx relayed from a bare far 2xx (`capability`), a
2xx forwarded that the emitter had been sent (`cancel`; `ack`, where the view holds an earlier
2xx of the dialog), a far UAS's answer carried back after a CANCEL (`cancel`), a `sess-version`
gap inherited from a description taken on another call (`offer_answer`), a provisional or PRACK
passed on (`prack`).

- **Live drops it**, hit and occasion alike (`at_vantage`). The live audit gates the system
  under test, and a peer's violation the SUT forwarded is not the SUT's own. A replay cancels a
  SUT finding through one statement only: a `sut` entry that `relays` a party's entry (§3). That
  entry exists only for a `RELAYABLE` rule's pair, so a relayed SUT finding kept live would fail
  runs nothing cancels.
- **The capture keeps it**, flagged, in hits and occasions; the census prints originated apart
  from relayed onward. The census counts what the wire carries: dropping the hit changes its
  bytes. In a replay, a send-only scripted party that plays a forwarding element is charged
  live as the originator. The originator's own hit, stated on the carried hop's copy, already
  cancels that finding; the kept hit is the only statement where the forwarded copy's content
  differs (body or tags), and without it the finding is a source fault.
- The live rule population leaves relayed occasions out and the census counts them. The two
  populations are never compared.

### 2. Relay lanes: skipped live, none skipped in the capture

For a rule that judges what a lane authored, the live adapter skips the lanes `relay_lanes`
names: a bind declared `{Proxy}`-only, or one that both took and sent one dialog's establishing
INVITE. The capture runs every rule on every leg, only the one-message rules on a leg whose
opening request is set aside, and skips no lane; it only labels each endpoint platform or peer.
It gets no relay skip. A relay skip drops a finding by the lane that reports it: on a taker row
it drops the origin's hit where a forwarding hop takes it and keeps the forwarded copy, live and
in a capture alike. In a capture it would also drop the findings of a B2BUA that keeps Call-ID
and tags, which builds what it sends. Live keeps its skip: a live relay lane is a proxy, a
harness party or the proxy under test, never a B2BUA under test, which gives each leg its own
Call-ID. The cost is that those rows never judge the proxy under test's own sends. The census
measurement is in the appendix, §3.

### 3. Relayed onward: capture only

`sip_pcap::rfc::relay` pairs a hit of a `RELAYABLE` rule with the same rule's hit on another leg
of the call group, inside the copy's transaction, and names its origin. A live view is one
bind's, so the live adapter pairs nothing across legs. The pairing's consumer is the replay
document: `ts/pipeline` states the pair as a `sut` entry that `relays` the party's
(`docs/PCAP2TEST_PIVOT_V3.md` §11.1).

### 4. The repeat mark answers each vantage's question

`Msg::repeat` is filled by the adapter. A rule reads it as "opens no obligation, may meet one".

- **Live** (`sip_net_testkit::repeat`): the byte test the harness absorption seam shares, so the
  audit's wire view and the TU view agree on a byte-identical repeat. A datagram is a repeat
  where it is byte-identical to any bytes its bind noted under its transaction key (Call-ID,
  top-Via branch and method, plus CSeq and status for a final), and it repeats the first
  sighting of those bytes. So two forks' 2xx interleaved under one key (A, B, A) mark the third
  copy, as a capture does. The key holds no source address and the send tables no destination:
  §17.1.3 and §17.2.3 match a transaction by branch. `RepeatTables` holds no time, so the mark
  has no time bound. The seam's §17.2.3 path also absorbs a copy whatever its bytes (a
  non-INVITE one until Timer J); the audit leaves such a copy fresh. A 1xx is never marked: a
  second 180 is ring again, and a reliable provisional's retransmission is the UAC's to discard
  (RFC 3262 §4).
- **Capture** (`sip_pcap::callfacts::mark_repeats`): the same datagram on a timer. A message
  repeats an earlier one of the leg with the same source and destination, byte for byte, within
  32 s (64·T1 at the default T1) of the earliest such copy. A leg spans several hops, so the
  same bytes at another hop are the forwarded copy, not a repeat. A 100 Trying and a reliable
  1xx are marked; an unreliable 1xx rides no timer and is never marked.
- **`rung-byte-identical`** reads neither mark. It keys an identity (ends, hop, transaction,
  status, To tag, `RSeq`) within 64·T1 of its first copy and compares the copies itself, byte
  for byte but for the order between header names (`sip_message::sniff::same_message`).
- **Loss facts** (`Ident`) **and the offer/answer reading** (`ProvisionalId`) tell a
  reliable 1xx's copies apart by `RSeq`: two `RSeq` on one transaction are two messages.

So one call reads differently where:

- the same bytes come back under one key more than 32 s later: marked live, fresh in a capture;
- a 100 Trying or a reliable 1xx is re-sent: fresh live, marked in a capture;
- a copy comes from another address, as a backup re-sending a retained emission (ADR-0032):
  marked live in the taker's view, fresh in a capture.

## Consequences

- The census and the replay are unchanged; the `wire.rs` contract names each adapter's mark.
- A rule that skips repeats can read one call differently across adapters only in the cases of
  §4. No real call is shown to flip.
- A key's table grows with each distinct image it carries, full bytes and no cap: it lives only
  on a recorded bind, in the audit pass and in the functional absorption seam, which hold those
  bytes already.

## Considered and rejected

- **A capture relay skip mirroring live** (§2). Most hits it drops are real findings.
- **A 64·T1 envelope on the live mark.** The tables are shared, so a copy past it would reach
  the TU through the absorption seam, and the envelope would have to come from the run's T1. No
  live case shows the difference.
- **One repeat definition in `rfc-rules`.** The marks answer different questions: the census
  and the replay extractor's `retransmits` collapse read the capture's, the absorption seam the
  live one.
- **One relayed policy.** Kept live, a relayed SUT finding gates where no `relays` statement
  exists. Dropped from the capture, the census output changes, and a forwarding scripted
  party's live finding on a copy whose content differs becomes a source fault.
