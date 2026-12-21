# An advertisement names only what the stack serves

**Status:** accepted.

**Owner:** the stack's own set and the narrowing in
`crates/sip-message/src/generators/capabilities.rs` (`B2BUA_ALLOW`, `B2BUA_SUPPORTED`,
`CapabilitySet::served`); the withheld extensions and the verbatim relay's narrowing in
`crates/sip-message/src/generators/relay.rs` (`WITHHELD_OPTION_TAGS`); the faces in
`crates/b2bua-core/src/rules/capabilities.rs`; the refusal of a declared set in
`crates/b2bua-core/src/rules/kinds_held.rs` and `crates/b2bua-sdk/src/config/validate.rs`.

## Context

`Allow` lists "the set of methods supported by the UA generating the message" (RFC 3261 §20.5)
and `Supported` "all the extensions supported by the UAC or UAS" (§20.37). A back-to-back UA
generates every message it sends, so what those lines state is a claim about this stack, whoever
stated it first.

The relay carried a peer's lines through verbatim. A party then read that the stack accepts
methods it refuses (`SUBSCRIBE`, `PUBLISH`: 405) and serves an extension it withholds:
`Replaces` (RFC 3891) names a dialog by Call-ID and both tags, which this stack re-mints per leg,
so the relay drops the header and refuses a REFER whose Refer-To carries one. The stack's own
`Allow` meanwhile left out `MESSAGE`, which it relays in a dialog.

## Decision

1. **The stack's own set is what it serves.** `B2BUA_ALLOW` lists every method the stack relays
   or answers in a dialog (`InDialogMethod`), plus ACK and CANCEL, `MESSAGE` included; a unit
   test ties the two. Every other method is refused. An untagged `MESSAGE` naming no call then
   draws 481, as every method the stack serves in a dialog only does; a method outside `Allow`
   draws 405 with `Allow` (§8.2.1).
2. **One list of withheld extensions.** `WITHHELD_OPTION_TAGS` names the option tag of each
   extension whose header the relay withholds (`replaces`). None is in `B2BUA_SUPPORTED`, so a
   request requiring one draws 420 naming it (§8.2.2.3).
3. **A relayed advertisement is narrowed, on both paths.** The rendered one (`relaying_in`, a
   re-INVITE's carried `Allow`) and the verbatim one (`relayable_headers`, the lines of a relayed
   in-dialog request or its final) state the peer's set less the methods the stack refuses and
   the tags it withholds. What survives keeps the peer's order; a line that loses nothing rides
   byte for byte; a line left naming nothing is not sent, while one the peer stated empty still
   is. The relay never widens or invents an advertisement.
4. **A declared set naming what the stack does not serve is refused.** The worker's own sets
   (`node_capabilities`, `minted_final_advertisement`) fail `validate`, which refuses the start.
   A call's declaration, a face's or a kind's, is left out where the decision's features fold
   into the call and reported, as an entry past the kind bound is. A decision's explicit
   `header_updates` stay verbatim: they are the decision layer's bytes.
5. **No `Allow-Events` is relayed.** It names the packages its sender processes SUBSCRIBE for
   (RFC 6665 §4.4.4) and the stack refuses every SUBSCRIBE, so the relay withholds it
   (`WITHHELD`) and the stack states none; a REFER's subscription needs none (RFC 3515 §2.4.4).
   A decision's statement of it, `header_updates` included, is refused at mint: it is a bound
   header (`HeaderName::stated_at_mint`); a service's line of it on a request it authors is left
   out (`authored_lines`).

## Consequences

- A relayed tag the stack neither withholds nor understands (`precondition`, `histinfo`, ...)
  still rides, and a later request requiring it draws this stack's 420. Narrowing every relayed
  `Supported` to the understood set would strip most tags from most calls and break the end to
  end negotiation of extensions the stack carries without taking part.
- `norefersub` (RFC 4488) rides where a service answers the REFER itself; it is not narrowed.
- A capture of a platform that relayed these lines verbatim replays with the dropped tokens as
  deltas.
- A proxy reading a backend's own advertisement (`CapabilitySet::relayed`) is no relay and is
  not narrowed.
