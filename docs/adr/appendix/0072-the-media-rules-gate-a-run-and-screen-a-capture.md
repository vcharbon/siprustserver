# The media rules: each kind, its rule and its level

Appendix to [ADR-0072](../0072-the-media-rules-gate-a-run-and-screen-a-capture.md). A kind is
named `<rule token>` and its name (`media-sequence` / `gap`). "Screen" is a capture's screening,
"assert" a test's verdict; `crates/rtp-rules/src/rule.rs` (`Kind::level`) holds the table.

| rule | kind | screen | assert | reference |
| --- | --- | --- | --- | --- |
| `media-sequence` | gap | note | gate | RFC 3550 §5.1, appendix A.1 |
| | loss (a gap the trace explains) | note | note | |
| | reordered, duplicate | note | gate | |
| | jump | gate | gate | |
| `media-timestamp` | step | note | gate | RFC 3550 §5.1; RFC 3551 §4.1, §6 |
| `media-marker` | missing, inside-talkspurt | note | note | RFC 3551 §4.1 (SHOULD) |
| `media-ssrc` | change, continues | note | note | RFC 3550 §5.1, §8 |
| | interleaved | note | gate | this project's rule |
| `media-telephone-event` | marker-missing | note | gate | RFC 4733 §2.5.1.2 |
| | start-unseen | note | note | |
| | marker-repeated | gate | gate | §2.5.1.2, §2.5.1.3 |
| | final-not-repeated | note | note | §2.5.1.4 (SHOULD) |
| `media-rtcp` | sender-silent | gate | gate | RFC 3550 §6.4.1 |
| | port | note | note | RFC 3550 §11; RFC 3605 §2.1; RFC 5761 §5.1 |
| `media-payload-type` | outside | gate | gate | RFC 3264 §5.1, §6.1 |
| `media-address` | unstated, unpaired | gate | gate | this project's rule |
| | not-in-force | gate | gate | RFC 3264 §4, §8.3.1 |
| `media-direction` | closed | gate | gate | this project's rule on RFC 3264 §5.1, §8.4 |
| `media-lifetime` | before, after-end | gate | gate | this project's rule; RFC 3261 §15.1.1 |
| `media-pass-through` | invented, altered, late, echoed, crossed | gate | gate | this project's rule |
| | not-forwarded | note | gate | |
| | unpaired | note | gate | |
| | dropped | note | note | |

## Scenarios the levels answer

- **A relay keeps a stated source's packet.** The packet reached the relay, its source is stated,
  its direction open, both legs settled and open toward the far party: not-forwarded, gating a
  test. Screening, the capture point may have missed the copy: a note.
- **An anchor applies a hold at its offer.** Alice's sendonly offer reaches the relay, which stops
  forwarding to her before bob answers: alice's leg has an exchange under way, so what the relay
  keeps is dropped, a note; once the relay's recvonly answer is known, its leg toward alice no
  longer sends.
- **An anchor stops at a BYE before ending the far leg.** Alice's BYE reaches the relay, which
  stops forwarding to her before its own BYE to bob leaves: the relay's end of alice's leg has
  ended, so bob's packets meanwhile are dropped, a note.
- **A strict relay keeps an unstated source's packet.** The packet is not entitled: dropped, a
  note; the unstated source itself is `media-address` / unstated, charged to its sender.
- **Packets in flight at a BYE through a relay.** The relay's end of the far leg ends first; what
  reaches the relay after is dropped, a note. Its copies of what it forwards are not judged by
  `media-lifetime` or `media-direction`, which judged the packet in.
- **A party's breach through a relay.** A copy equal to its packet does not raise again a kind the
  packet raised: the breach is charged once, to the party; a kind only the copy shows is charged
  to the element by name.
- **An event seen from its middle** (a capture started mid-event, or its first packet lost before
  a relay): start-unseen, a note; an event whose first packet the flow saw unmarked: marker-missing.
