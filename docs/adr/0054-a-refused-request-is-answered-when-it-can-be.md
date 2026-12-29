# A refused request is answered when it can be

**Status:** accepted (2026-10-22)

**Owner:** `crates/sip-message` (`src/error.rs`, `src/parser/custom/partial.rs`,
`src/parser/custom/headers.rs`, `src/generators/invalid_request.rs`,
`src/header/warning.rs`), `crates/sip-txn` (`src/parse_refusal.rs`,
`src/layer/parse_refusal.rs`), `crates/sip-proxy` (`src/parse_refusals.rs`,
`src/core/request/parse_refusal.rs`).

Amends ADR-0051 (a parse failure drops the packet).

## Context

A request the parser refused was dropped silently at both ingresses, the
transaction layer's and the proxy's stateless path. Its sender retransmits
until Timer B or F, then reports a timeout, where RFC 3261 lets the element
answer 400 (§8.2.6 for a UAS, §16.3 for a proxy; §18.3 for a datagram shorter
than its Content-Length) as long as it can build the response. Building it
needs the fields a response echoes (§8.2.6.2): Via, From, To, Call-ID, CSeq.

## Decision

### 1. The error carries what a response needs

`SipParseError { reason, partial, answer }`. `reason` names the first rule the
message broke, `answer` the response it draws. `partial` is present exactly when a
response can answer the request correctly:

- the request line parses, or reads but for a version `SIP/<digits>.<digits>`
  other than 2.0, and the request is no ACK (§17: an ACK draws no response);
- every Via entry, the From, the To, the Call-ID and the CSeq pass the parse's
  full rules (all Vias are echoed, so all must read), and the CSeq names the
  request line's method (a response naming another matches no client
  transaction, §17.1.3);
- no limit stopped the parse.

It holds the method, the five fields typed, and their lines as received.

### 2. The header split reads past a refused line

A header line that breaks the grammar or a gate beyond it (ADR-0001) is left
out and the split reads on, so the five fields after it are still read; the
first refused line is the one reported. A limit (the header length) stops the
split at once and leaves no partial: a message past a limit is not worth
reading further. The first-ingress bound (ADR-0001) is no limit of the read: the
message was read whole, so a request past it leaves its partial and is answered.
A refused line naming Via, From, To, Call-ID or CSeq leaves
no partial either, since the field it held is not echoed, and so does a refused
line whose name did not read, which may have been any of them. A name no colon
follows did not read: what was read may be a part of a name (`Vi a:` may be a
Via). A line holding
a byte that is not UTF-8 (RFC 3629) is a refused line: the message is refused
as not UTF-8, and answered when the five fields read.

### 3. The answer

`400 Invalid Request`, built in `sip-message` from the partial alone: Via,
From, To, Call-ID and CSeq echoed byte for byte, the top Via stamped with the
packet's source (`received`, a requested `rport`: §18.2.1, RFC 3581 §4), a
To-tag added to a To that has none, and `Warning: 399 <agent> "<reason>"`. The
agent is the element's advertised `hostport` (the receiving face's advertised
address on the proxy; the configured advertised address in the transaction
layer, else the address the 400 leaves from). The warn-text keeps ASCII
letters, digits, space and `.,:;-_()/=+'@[]<>`, every other byte becomes `?`,
and it stops at 200 bytes: no byte of a reason can close the quoted-string or
the header line, and no escaping is needed. No body.

A request refused for a body coded in an encoding the stack does not decode (a
`Content-Encoding` other than `identity` on a body it reads) is answered `415
Unsupported Media Type` instead, stating `Accept-Encoding: identity` (§8.2.3,
§21.4.13). A worker, never the proxy (§16.3), also answers 415, stating
`Accept: application/sdp`, to an INVITE or an UPDATE whose non-empty
`application/sdp` body or part stands under a `Content-Disposition` type other
than `session`, `early-session` and `by-reference`. These are read as they
come: one stated `handling=optional`, a part framed, at any level, in a body or
part so stated or in a `multipart/alternative` one, a part whose disposition
does not read, and one in any other message, a PRACK included (RFC 3262 §3).

A request of another SIP version that leaves a partial is answered `505 Version
Not Supported` (§21.5.6) in SIP/2.0, whatever other line is refused: the start
line comes first.
Everything else here and below holds for a 415 and a 505 as for the 400.

The 400 is stateless: no server transaction, sent to its stamped top Via's
response target, where every response to that request goes (§18.2.2, RFC 3581
§4). Every copy of the request is answered again under the same
To-tag (derived from the request with a per-instance secret, §8.2.6.2). The
ACK to a 400 under that derived To-tag ends at the element that sent it: the
transaction layer recognises the tag on an ACK matching no transaction, the
proxy absorbs it as the ACK to its own non-2xx final. A request that already
had a To-tag keeps it in the 400 (a re-INVITE keeps the dialog's), so no
stateless element can recognise its ACK, and the ACK travels on to the call it
names. There it answers an INVITE the call never saw, as the ACK of any final a
hop gave that re-INVITE does: ADR-0055 §4's trigger 3 ignores it, and on a call
a takeover copy served ends the call with a clean BYE.

A missing Contact on a new request is no ingress refusal: the Contact is the
remote target of a dialog the request may never open. The element that would
establish the dialog answers it 400 there, so a refusal that comes first wins:
a request at `Max-Forwards: 0` is answered 483 (§16.3) whatever it lacks.

### 4. What is never answered

A response, an ACK, a request without a partial (one whose version is off its
grammar included), a limit refusal, a header block holding a bare CR or LF:
each is dropped.

### 5. One cap per ingress

A token bucket of 100 tokens refilling at 100 a second caps the 400s of one
ingress (the transaction layer's owner, the proxy's recv shards together), so a
flood of malformed requests whose source may be forged draws a bounded rate of
answers. A datagram that no 400 can answer never touches the cap. The
counters: answered, dropped by the cap, dropped unanswered
(`*_parse_refusals_answered_total`, `*_parse_refusals_capped_total`,
`*_parse_errors_total`), in the transaction layer and the proxy alike.

## Considered and rejected

- **An error kind hierarchy, and accepting a message minus its bad optional
  header.** Costs a classification of every rule for traffic that is rare; the
  parser is made stricter instead (ADR-0053), and a refusal is answered or
  dropped, never repaired.
- **A server transaction for the 400.** It would hold state for traffic that
  is malformed by definition; a stateless answer to every copy costs one
  bucket token per copy and nothing else.
- **Escaping the reason in the warn-text.** Quoted-pairs and `%XX` keep every
  byte but add a decoding rule a reader must know.

## Consequences

- A sender of a readable but refused request learns it at once, with the rule
  named in the Warning, instead of timing out.
- Reflection is bounded: a 400 is the request's echoed headers plus a status
  line, a To-tag, a Warning of at most about 240 bytes and `Content-Length: 0`,
  and the cap bounds how many are sent.
