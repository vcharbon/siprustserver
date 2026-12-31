# Appendix: Port the custom SIP parser whole; keep rvoip-sip-core as a dev-only parity oracle

The decision part: [ADR-0001](../0001-port-custom-parser-rvoip-as-parity-oracle.md).

## The gates beyond the grammar

The wire-grammar gates mostly enforce RFC 3261 §25.1 as written, every URI
through one reader (ADR-0053). These refuse what the grammar or the RFC's
compatibility rules admit, on purpose:

- **No RFC 2543 compatibility.** RFC compliance is the goal, except where an RFC
  keeps a shape only for compatibility with RFC 2543: such a shape is refused like
  any other off-grammar shape, and a deployment may name an exemption.

- **The magic cookie.** The topmost Via's branch starts with `z9hG4bK`
  (§8.1.1.7), in any case like the rest of the branch (§7.3.1), and carries an
  identifier after it. A scope choice: RFC 2543
  elements are not served, departing from the backward-compatible matching of
  §17.2.3, so RFC 4475 §3.1.1.1, §3.1.1.7 and §3.4.1 are refused, and so is
  §3.2.1's bare cookie.
- **The transport allowlist.** The topmost Via, the hop this element answers,
  names a transport of `SipParserLimits::allowed_transports`. A lower Via may
  name any transport §25.1 admits.
- **Ports.** A port is at most 65535; port 0 is refused on the topmost Via and
  in a URI, and read on a lower Via.
- **IPv4 octets.** An octet of an IPv4 host in a URI or a Via sent-by is at
  most 255 and carries no leading zero (`1*3DIGIT` admits both): an octal
  reading of `010` names another host.
- **Status codes.** A status code is 100 to 699. `extension-code = 3DIGIT` admits
  `099` and `700`, but §7.2 has it that "SIP/2.0 allows six values for the first
  digit", 1 to 6, and RFC 4475 §3.1.2.19 has an element drop a response "larger
  than 699". A class no element defines has no final or provisional reading.
- **One parameter of a name.** A parameter name appears once in a header value
  (§7.3.1) and in a URI (§19.1.1), a From or To tag included. A URI written with
  one parameter twice with one value reads as one copy, and the stack's own
  output carries one copy; ingress refuses it unless an exemption names that
  parameter of that header. A repeat with a different value is always refused.
- **One line of a single-valued header.** A header the stack lists as
  single-valued (`header::SINGLE_VALUED`), from its RFC grammar with errata,
  appears once (§7.3.1), compact forms counted; a second line refuses the
  message. A header the stack does not list may repeat.
- **Readable credentials.** An Authorization or Proxy-Authorization that
  `Credentials::parse` does not read is refused with its message, whatever its
  scheme (§22.4).
- **What a request states.** A request carries a From tag (§8.1.1.3) and a
  Max-Forwards (§8.1.1). One that can open a dialog (INVITE, SUBSCRIBE, NOTIFY,
  REFER) carries a Contact (§8.1.1.8), the dialog's remote target, which is
  required where the element would establish the dialog, not at ingress: a new
  request with no Contact reads, and the element refuses it 400 before it
  dials a leg or answers 2xx, after any refusal that comes first (a spent
  Max-Forwards' 483, §16.3; no route). An in-dialog one with no Contact is
  refused at ingress. A 2xx to INVITE, SUBSCRIBE or REFER carries a Contact
  (§12.1.1, RFC 3515 §2.4.4), refused at ingress without one: that dialog is
  being established. A 1xx may carry none, and so may a 2xx to a NOTIFY. Every
  response but a 100 carries a To-tag (§8.2.6.2).
- **Exemptions.** `SipParserLimits::exemptions` names each shape a deployment
  accepts against the RFC: empty by default, each a stated setting read from
  `SIP_EXEMPTIONS` on every tier, consulted only by the ingress gate. Only a
  shape with one reading can be exempted, and every typed reader reads it on
  every deployment, so a stored read and a takeover need no setting:
  `repeat:<header>.uri:<param>` (a URI parameter written twice with one value,
  on From, To, Contact, Route, Record-Route or Refer-To), `bare-user-semicolon`
  (a bare From or To whose `;` comes before its `@`, which §20 brackets, read up
  to an `@` outside any quoted-string once the strict read fails),
  `max-forwards:absent` (a request with no Max-Forwards, read as 70, §16.6) and
  `options-body-no-type` (a 200 to OPTIONS whose body states no Content-Type,
  §20.15, read as no session description). A
  non-fatal identity header in an exempted shape reads as any other value of it
  (ADR-0053 §5).
- **A URI's `maddr`.** A URI a request is sent to or routed on (Request-URI,
  Contact, Route, Record-Route; Refer-To and Reply-To at their typed read) names
  a host in its `maddr`, or has none: `other-param` admits a flag, a port or a
  bracketed name, and none has a target to read.
- **Numeric headers.** A header of the numeric registry carries a decimal value
  within its range, digits only, followed by nothing but the tail its grammar
  has: CSeq's method, a session timer's parameters read by the strict parameter
  reader. CSeq reads 0 to 2^32-1 in or out of a dialog (§20.16; §8.1.1.5's bound
  is the sender's first number), RSeq and RAck's response-num 1 to 2^32-1
  (RFC 3262 §7.1).
- **A body a reader can frame.** A message with a body states its Content-Type
  (§20.15), and a `multipart/…` one names one boundary of 1 to 70 `bchars`, the
  last no space (RFC 2046 §5.1.1). RFC 2046 §5.1.1 recognises a delimiter by
  the start of its line, so a message body refuses each framing with no one
  reading: a line starting with `--boundary` that is no delimiter (`--bb`
  under `b`), a delimiter line ended by LF alone (a delimiter line ends in
  CRLF), two delimiter lines sharing one CRLF, and a first delimiter that
  closes. A Content-Disposition reads whole (§20.11), since it decides whether
  a body is a session description.
- **Empty values.** A Via, Contact, Route, Record-Route, Content-Type or
  Content-Disposition line holding no value, and an empty entry of a comma list,
  is refused: their grammar needs one. `Supported:`, `Allow:`, `Accept:` and `Accept-Encoding:`
  stay legal.

A gate refuses like any other rule: a refused request whose echoed fields read
is answered 400 (ADR-0054).

## A response never follows a Via's `maddr`, and a URI's `maddr` is its target

A Via carrying `maddr` is accepted and relayed, and its `maddr` chooses no
destination. A response goes to `received` and `rport` as the receiving hop
stamped them, else to the sent-by (`Via::response_target`). This departs on
purpose from RFC 3261 §18.2.2, which forwards a response to the `maddr`, and from
the `maddr` condition of RFC 3581 §4.

- **It would let any sender aim our traffic.** The `received` stamp ties a
  response to the address the request came from. A Via's `maddr` is text the
  sender wrote, so honoring it sends each response to whichever address the
  sender names, with no check that the address asked for anything. RFC 3261
  §26.1.5 describes this kind of attack using a falsified source address and Via;
  `maddr` would not even need the source address falsified, so source-address
  filtering would not stop it. A multicast `maddr` would also spread the response
  to a whole group.
- **Its purpose does not arise here.** §18.1.1 has a client add `maddr` when it
  sends a request to a multicast address. This stack joins no multicast group, so
  a request reaching it was sent to a unicast address, and the response target
  already holds what the response needs.

A URI is different. Its host is already chosen by whoever wrote the URI, so its
`maddr` adds no steering where the author of the host wrote it, and RFC 3261 §16.5
and RFC 3263 §4 make it the target.
A URI's `maddr` is honored, at the URI's own port, wherever a URI picks the next
hop (`Uri::next_hop`): a remote target, a Route entry, a decided Request-URI, a
relayed one. It stays on the Request-URI sent onward, and the stack never mints
one. A proxy strips a Request-URI's `maddr` naming itself (§16.4) and takes a Route
naming itself by `maddr` as its own.

An inbound Request-URI on a proxy's external face chooses no destination: there a
sender is asking the proxy to take the request, and following what it wrote would
make the proxy an open relay. The request reaches a worker, which decides what it
sends onward. A deployment whose decision service states the host of a request it
reads hands that service no `maddr` of the caller's: neither honored nor passed on,
so no copied parameter pairs the service's host with the caller's address.

The Via rule matches ADR-0048: of a response's address the sender chooses only the
port, at its sent-by with no `rport`, and the IP stays the packet's source. Serving
multicast SIP would reopen it, and would need a way to check the `maddr` against
the group the request actually arrived on.

## The bounds

A party's new request meets one bound, at the hop it first reaches, and everything
after that hop reads with room. A refusal happens once, where it can be answered:
a message a party's first hop accepts never fails a later read of this stack
because of what a hop legitimately added.

**The first-ingress bound** (`SipParserLimits::first_ingress`) is a stated
exception to the goal that every valid message parses:

- **A header line** is at most 8,192 bytes, `name + ": " + value`, unfolded and
  trimmed.
- **A Request-URI** is at most 8,192 bytes, so a Contact URI that fits its line
  can become the Request-URI of this stack's request.
- **A header block** is at most 100 lines, its start line and fold continuations
  included.

It holds a request with no To-tag at its first hop: the front proxy's external
face, on a proxy with one face a source that is no registry worker, or a worker
with no proxy (`at_first_ingress`). One past it is answered 400 there (ADR-0054).
A request with a To-tag carries what hops added to its dialog's lines, so it
meets no bound of its own: a body already reaches the datagram, so a bound on it
would not lower what a party can spend on the proxy's memo.

The INVITE a worker dials is a new request, and its next hop reads it at first
ingress: the worker holds the lines it mints to the same bound. A line a decision
states fits it, or is left out and handed back. The Call-ID derived from the
caller's fits it, or gives way to one the worker mints. The From and To fit it as
the worker writes them, in angle brackets, the From under the tag the worker draws
(RFC 3261 §8.1.1.3). One that does not fit, stated or relayed, dials no leg, and the
caller gets its final: the bare 503 of ADR-0022 X3 on the first route, as on a
failover. A stated one is never replaced by the relayed one (`relay::identity_line`).
The head of the INVITE as it leaves, its start line, the lines of the caller relayed,
a decision's, the worker's own and the lines the call's stated headers stamp on it,
fits the bound on lines as the reader counts them, or the INVITE dials no leg either
(`relay::dialled_head`, `stated_headers::held_as_stamped`), the adds a decision states
counted with the rest: they are never left out to fit. Behind the front proxy that bound does not apply: the proxy reads
what a worker sends with room. A caller's own text can take an INVITE past the head's
bound or a From or To past its line's, so such a refusal is counted under its reason in
`b2bua_legs_not_dialled_total` (`head_lines`, `identity_line`) and logs nothing per
call (`relay::past_bound`).

**The room** (`max_*`) is what every read of the wire is held to. A line and a
Request-URI are bounded by the datagram, 65,535 bytes: a hop adds `received` and
`rport`, a To-tag, and lines a worker writes from a party's values, its Via and
Contact carrying the Call-ID and From tag escaped, which no constant smaller than
the datagram holds. A block has 32 lines past the bound: a forward adds its Via,
a double Record-Route and a Max-Forwards, a worker a preloaded Route and what a
route states. A hop's edit of a comma-folded line keeps it on one line, so no edit
adds a line per value. A message past the room is refused unanswered, with no
partial. A body already reaches the datagram, and the proxy's memo counts the
bytes of what it keeps, so the room costs nothing a party could not spend today.

**A session description** (`DescriptionBound`) is laid stream by stream on what the
other party holds and compared line by line, so its shape costs more than its bytes.
One pass counts it before any reader takes it, and none is trimmed: it is whole or it
is refused. The values are far above a session of several streams each offered several
ways. Where it is held:

| The description is in | It draws |
|---|---|
| a new INVITE | 488 before the routing decision, nobody dialled, a CDR of cause `Admission` (`OnSight`) |
| a re-INVITE or an UPDATE | 488, the dialog, its session and the call unchanged (the dialog gate, ADR-0041) |
| a 2xx to an INVITE | the call ends as at a per-call cap (ADR-0057 §4): the 2xx is ACKed, ahead of the BYE or as its next copy comes back, its offer rejected in the ACK (RFC 3261 §13.2.2.4, RFC 3264 §6), and a caller with no answer gets 503 |
| a provisional | the same: the leg is CANCELled, a reliable one PRACKed first (RFC 3262 §4) |
| an ACK, a PRACK, a 2xx to an UPDATE or a PRACK | the same: a PRACK naming a provisional shown is answered 200 (RFC 3262 §3), each stream of an offer it makes rejected there (§5) |

It reads no description on a leg going away, nor in the 2xx of a fork that lost: that
message is acknowledged and its dialog ended whatever it carries. A body in no
offer/answer exchange, an INFO's or a 488's own, is relayed as written.
A body a decision engine states has none of its own: it is the deployment's, under the
bound on its answer's bytes. A session this stack restates for a new author grows no
media section past the 64: the stream takes a slot of another type (RFC 3264 §8.3.3).
`b2bua_descriptions_past_bound_total{bound}` counts each.

A process states these once, at startup, and every stage that reads its wire holds
the one parser built from them: the proxy's intake hook and core, a worker's
ingress brake and transaction layer. A stored image is read under none of them
(ADR-0053 §6).

The band this leaves is the datagram. A message this stack builds can pass the
largest UDP payload of its destination's family, 65,507 bytes over IPv4 and 65,527
over IPv6, though each line it copied fit: a callee's 2xx whose Contact fills a
datagram leaves no room for the ACK and BYE naming that target, a caller's INVITE
near a datagram none for its b-leg with the worker's Via and Contact, and a
callee's 2xx with a long relayed line none on the caller's face. What cannot leave
is a result, not a loss:

- **A worker's own request that would open a client transaction** fails at
  once, before the socket, as a dead hop's does (`router::cannot_leave`, counted
  in `b2bua_outbound_unsent_total{reason="too_long"}`). A b-leg INVITE reaches
  the failure consult (`origin` `transaction_timeout`, `timeout_kind`
  `response`), so another route may connect; an in-dialog request reaches its
  timeout rule, so a BYE that cannot leave releases the call with its CDR at
  once. A decision service answering the same unsendable route again is bounded
  by its own retry budget and the setup timeout.
- **A relayed in-dialog request whose copy cannot leave** is answered 513 at
  once and the session stands: a re-INVITE leaves it unchanged (RFC 3261
  §14.1), a non-INVITE draws no 408 (RFC 4320 §4.2), and the other party hears
  nothing (`b2bua-harness`'s `relayed_request_too_large`). A relayed BYE, which
  the worker answers itself, ends its leg as the worker's own BYE does.
- **A response, an ACK, a CANCEL and a retained repeat** stay a counter: the
  socket refuses them (`b2bua_txn_send_errors_total`) and the transaction runs as
  if the message were lost. A 2xx that cannot reach the caller ends on its ladder
  and she gives up on Timer B; a callee left without an ACK ends his side on his
  2xx give-up (`router::oversize_send_tests`).
- **The front proxy** answers 513 Message Too Large (RFC 3261 §21.5.14), on the
  face it arrived on, to a request whose forward the socket refused as too long.
  An ACK is dropped. A response it relays stays a counter, and so does a forward to
  a name whose resolve sends it later, off the request's path.
