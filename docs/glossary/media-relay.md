# Media relay vocabulary

Full definitions of the terms [CONTEXT.md](../../CONTEXT.md) indexes under "Media relay vocabulary".

**Media relay**:
What forwards a call's media datagrams between the call's two far parties.
In the clear no byte of a datagram decides where it goes, so any codec, SRTP and
RTCP (RFC 3550) pass alike; its RTP header and its RTCP reports are read for the side's statistics. Its ports' buffers are sized for audio (ADR-0093 §3).
`media-relay-core` holds its state, sans-IO: commands, datagrams and time
come in as arguments, decisions go out as values. `media-relay`
binds its ports on a `SignalingNetwork`, in one control task, and carries the
datagrams in its **media owners**, one or several, each on one thread with the
media state of its sessions, a session with one for its life, and a task for
each of their ports (ADR-0093).
_Avoid_: "media leg", which is a leg dialled toward a media server; "RTP
proxy".

**Relay session**:
One call's media path through a media relay: two **relay sides**, named by the
controller that commands it (`SessionId`). A command repeated on the same
session is answered from the same state. The session stays until its
controller releases it; a repeated release answers that nothing was held.
_Avoid_: "media session".

**Relay side**:
One end of a relay session, `A` or `B`: a **port pair** facing one far party.
A datagram that arrives on one side leaves from the other side's port of the
same component. Its counters are per direction: what it received from its far
party, what it sent to it, and what it dropped, by reason. Its statistics
(`media_relay_core::SideStatistics`, ADR-0096) are of the RTP its far party
sent: loss, order, jitter, instants and payload types, by source and in all;
and of what that party reports in RTCP of the media sent to it.
_Avoid_: "leg" (the call model's), "peer" (an HA node).

**Relay interface**:
The network interface of the relay a relay side opens on, so its port pair
faces the network of its far party: a call between two networks has the
side facing the caller on one and the side facing every leg the call dials
on the other. The opening of the session names it for each side
(`b2bua::anchor::OpenSide`); a side it leaves unnamed opens on the relay's
choice. A route states it for each side, in its features
(`call::features::MediaInterfaces`), read once, at the opening the route's
consult asks; a route that states none asks an opening naming no side and
writes no interface in the call's record. A side's interface is fixed for
the session's life: a failover route asks no second opening. A re-ask of
an undecided call opens the session on the interfaces its own route
states, whatever an earlier owner's opening of it named.
The in-process relay binds each interface's own IP and port range (ADR-0093 §8).

**Secured side**:
A relay side whose media is SRTP under keys exchanged by SDES, in the suites
its route states in order of preference (`call::features::MediaSecurity`,
one `SideSecurity` a side), read at the opening and at each leg dialled. A
side stated secured never carries clear media: until its party's line is
taken the relay is told it closed (`FarSecurity::Secured(None)`). A side a
route leaves unstated is plain, and on a worker that seals keys its party's
offer of SRTP is refused. What a refusal does, and when the relay's keys
toward the side are renewed, is ADR-0095's.
_Avoid_: "encrypted leg" (a leg's signalling may be TLS on its own).

**Port pair**:
A relay side's local ports: RTP on an even port, RTCP on the odd port above it
(RFC 3550 §11). The relay hands out the lowest pair of its configured range
never handed out, else the pair released longest ago, so a test's ports
follow from its commands and a released pair waits as long as the range
allows before it carries another session. A pair the network refuses to bind
is set aside behind every free pair. A full range is an answer, not a
failure.

**Far address**:
The address a relay side's controller states for its far party: the
connection address and port of the party's SDP, where the party receives and
so sends from (symmetric RTP, RFC 4961). Its RTCP address is an explicit one
(RFC 3605, any IP) or the RTP port plus one. An `a=rtcp` that names a domain
gives no RTCP address. When both descriptions of the exchange state
`a=rtcp-mux`, the party takes RTCP on its RTP address (RFC 5761 §5.1.1), and
that is its RTCP address. `sip_message` has one reader of these rules. A relay side hears its party
only from this address and sends to it; a changed far address takes effect
at the next datagram, and the same one stated again changes nothing. An
address on one of the relay's own IPs, whatever its port, at the unspecified,
a multicast or a broadcast IP, or on port 0 is refused, and never learned as a
source: the relay would send into itself, or to no single party. A relay on
the unspecified IP is told the IPs it is reached at, or does not start. The
unspecified address stated `inactive`, stated in source and with no RTCP
address, closes the side. It carries the direction the party's SDP states (RFC 3264
§6.1): the relay withholds RTP from a party whose direction receives
nothing (`sendonly`, `inactive`), counting it on the side it arrived on as
received and withheld, and sends RTCP whatever the direction (RFC 3264
§5.1). What a party sends against its own direction is forwarded. A
statement changing only the direction is a change. It also states the
side's **media source**, stated or learned; a statement changing only that
is a change too.

**Media source**:
How a relay side knows where its far party's media comes from. **Stated**
(the default): the side hears the far address alone (strict source).
**Learned**: the side takes the source its party's media comes from, RTP
and RTCP apart, sends the other side's media there, and holds to it; a
party behind an address translator, whose description states an address
it does not send from, is heard. A route states it for each side, in its
features (`call::features::MediaSources`): the side facing the caller, and
the side facing every leg the call dials. The engine carries it on every
far address of that side and reads nothing else of it; a side closed is
always stated, so that no source is taken where no party is. A route that
states none, or both stated, leaves the call's record as it was without
it. A relay whose port cannot learn (`AnchorPort::learns_sources`) holds
the stated address: a host gives it no route that states a learned side.
A statement that changes a learned side's addresses or its source opens
its **learning window**: for `media_relay_core::LEARNING_WINDOW` a source
ranked at least as near the stated address as any before it is forwarded,
the last one held, and at its end the source held is final. A stale or
foreign source that sends inside it is heard, and held if it sends last;
one that ranks nearer the stated address than the party is held from its
first datagram and the party refused. A call states a side only when what
it states changes.

**Attached early dialog**:
The early dialog of a forked callee (RFC 3261 §12.1.2) whose description the
callee side states before the answer. The core keeps each early dialog's own
description and picks one, the same on every relay. Among the live dialogs
that stated a description, a dialog that claims early media toward the caller
comes first, then the dialog of highest rank. A dialog claims when its latest
`P-Early-Media` (RFC 5009) is `sendrecv` or `sendonly`. `recvonly`,
`inactive` or no header claims nothing, and a later `inactive` withdraws the
claim; a later message with no header keeps the claim (RFC 5009 §8). The rank
rises only on a description that differs from the dialog's last one and on a
new claim (from no claim to a claim). A repeat, a withdrawal, `recvonly` and
`inactive` raise nothing. So a claiming dialog is displaced only by a later
dialog that claims too. The core reads the header on the callee's
provisionals, with or without a description, on its 2xx to a PRACK or an
UPDATE in the early dialog, and on its own early UPDATE once a rule relays
that UPDATE toward the caller: an UPDATE that the stack refuses or holds
states nothing. It reads the direction of the anchored stream's own media
line. When the attached dialog ends (a 199, RFC 6228, or the final of its
leg while another leg of the call rings), the dialog that comes first among
those left is attached. When no live dialog that is left stated a
description, the callee side is **closed**: the relay is told the unspecified
address at port 9 and `inactive`, so it forwards nothing either way and never
to a dialog that ended, until a dialog states a description. The failure of
the attempt itself (every leg that the call dialled has ended, and the
failure consult is pending) tells the relay nothing, on either side: during
the consult, the callee side still holds the failed dialog's address, for no
longer than the decision's deadline. When the call ends then, its session is
released. When the call goes on to another attempt, both sides are stated
at the new dial: the callee side closed, the caller side in her own
direction. The first dialog of that attempt that states a description opens
the callee side again. At the 2xx the callee side takes the winner's description, also
when the 2xx repeats none; a 2xx stating a hold keeps the address the dialog
last stated. When the stack holds no address of the winner (the cap dropped
its dialog, the dialog was never seen, or it states a hold and never stated
an address) and the 2xx states none, the callee side is closed, never left on
another fork, and `b2bua_early_answers_closed_total` counts it. When an
answer puts a party at an address family that its relay side does not have,
that side is closed too: the relay cannot send there. An offer of such an
address in an INVITE, a re-INVITE or an UPDATE gets a 488 before it is
relayed; an offer in a PRACK (RFC 3262 §5) does not, because RFC 3262 §3
requires a 2xx to a PRACK that matches its provisional, and the core does
not check its family. The call goes on, and the party's
next offer opens the side again. `b2bua_anchor_sides_closed_total` counts
each closing that the relay is told. A side is closed only in the cases
above. The media rules hold the winner's answer in force on a side that the
core closed at the answer, so they charge the relay for the media that it
drops there. The caller's media before the answer goes to the attached
dialog only. The core tracks 8 early dialogs a leg (`EARLY_DIALOGS_TRACKED`). For a
ninth, the leg's dialog that stated no description and that the core took
first goes. When none is left, a ninth that states a description drops the
dialog of lowest rank that is not attached, and a ninth that states none is
not tracked: a dialog that stated a description never goes for one that
states none. `b2bua_early_dialogs_untracked_total` counts each dialog that
goes or is not tracked. A dialog that goes and comes back is a new dialog to
the core, with no `P-Early-Media` of its own: the table is bounded, and what
it dropped is gone. The media rules keep no cap, so for such a dialog they
keep the `P-Early-Media` that it stated before, and the two can differ on
its direction. This is a limit. A side is stated only when what
it states changes: another attached dialog, the winner at the 2xx when it is
not the attached one, a re-INVITE or UPDATE that changes the RTP address, the
RTCP address or the direction. A call that is ending states nothing more.

**Early media direction**:
Before the answer, each side's stated direction is the narrowest of its
party's own and of what may cross before the answer. That is the narrowest
of two operands. The route's **media before the answer**
(`FeatureActivations::media_before_answer`) lets the caller's media cross
toward the callee or withholds it (`from_caller`), and the callee's toward
the caller (`from_callee`), each `allowed` where the route states none. The
attached dialog's `P-Early-Media` direction, from the callee's view
(`sendonly`: toward the caller only; `recvonly`: toward the callee only;
`inactive`: neither), lets both ways where it states none. Both sides are
narrowed, so a relay that withholds only toward a party that receives nothing
carries the same media as one that also drops what a party sends against its
direction. A side narrowed keeps its party's address: withheld both ways, it
is `inactive` there, never closed. At the 2xx the descriptions' own
directions hold alone, so a route that withholds states both sides again
there. A re-route replaces the route's operand with its own. The header is
used as it is received. A way is withheld whole: RTP of every payload type,
telephone events included; like the directions, it bounds RTP and not RTCP.

**Strict source**:
A relay port dropping, and counting on its side, every datagram whose source
is not exactly its side's stated address of the port's component: another
port of the stated IP, the former address after a change, and the party of a
released session on a reused pair are all foreign. Before its far address is
stated a side hears no one, and those datagrams are counted apart. A party
behind an address translator, whose source is not its stated address, is not
heard, unless its side's media source is learned: the side then holds the
source its learning window held last, and past the window every other
source is foreign. What it costs at a call's start: a callee sends from its answer, and
its first packets reach the relay while that answer reaches the element
that states the callee's address to it; those that reach the relay before then
are dropped, the first packet at most where media and signalling take the
same hop.
Toward the caller, the element states the callee's address before
it relays the answer and does not wait for the relay to take it: what she sends
sooner than that is dropped.

**Inactivity notice**:
What a relay session raises when the relay forwarded none of its
datagrams, RTP or RTCP, for the configured inactivity time, and again each
inactivity time it stays silent; a datagram forwarded starts it anew. A datagram
dropped, for any reason, is no activity, so a session with a side never
stated raises its notice while the other side's party sends. A datagram that
arrives at the instant the notice is due may be forwarded after it: the notice
stands. The session stays, and forwards, until its controller releases it.
While the controller is behind, one notice a session waits at most.

**Session gone notice**:
What a relay raises when it lets a session go with no release from its
controller (`Notice::Gone`). Every notice `media-relay` hands out
(`RelayNotice`) carries the session's name and the notice address last
stated with one of its far addresses, that of the node that last commanded
it; the relay keeps the address only while it holds the session. `media-relay`
lets a session go when a step made for it panics (ADR-0093 §4), when a media
owner is gone, which ends the relay, and at a test's `expire`; each unbinds
and frees it as a release does and counts it released.

**Relay session gone**:
What the engine learns when the relay no longer holds a call's session: a
far address answered not held, or a session gone notice the host delivers
(`GoneSource`). The worker posts one internal event naming the session, the
call's incarnation (`b2bua::anchor::session_gone`). A gate ahead of every
lookup passes it only to the live call of that incarnation resident on the
node; it drops every other one and never brings a call in (`GoneOutcome`:
no call, parked, another incarnation, the call already ending). The call
ends as any end the stack decides: a BYE to each confirmed leg, behind the
ACK of the leg's own 2xx (RFC 3261 §15), a CANCEL to each ringing leg, and a
503 to a caller not answered yet (ADR-0022). The record closes under
`Supervisor` once the caller holds a 2xx, `Admission` before, with the CDR
event reason `relay-session-gone`. The release stays owed and is answered
not held. The session is not opened again: its parties hold the old ports.
A call that states no new far address learns it only from a notice. A far
address the relay refuses is counted (`statements_refused`), and the call
goes on. The worker counts each session gone by source and outcome
(`RelayCounts::sessions_gone`).

**Notice inbox**:
The bounded inbox a host gives the worker with its relay
(`MediaRelay::with_notices`, `b2bua::anchor::notice_channel`). The host
delivers each session gone notice through its sender (`NoticeSender::gone`)
and never waits; the worker drains the inbox on a supervised task and posts a
relay session gone for each. The host delivers only a notice it has confirmed
is the relay's own: its source, and, where the transport does not prove that,
a query to the relay. The bound limits the hop from the host to the drain:
the drain posts on the worker's own re-entry channel and never waits, so the
inbox fills only while the drain does not run. A full inbox drops the notice
and counts it (`RelayCounts::notices_dropped`). A drain that panics starts
again: the notice it was posting is lost, the rest kept. A worker given no
inbox hears no notice.
A host may also deliver that a session is silent (`NoticeSender::silent`), its
relay's inactivity notice. A gate of the router, under the call's lock,
releases that session where no call owns it: none of its incarnation is
resident, active, ending or parked, and the node stores no record of one.
No call ends, and none is brought in. A node whose records may not all be back
since its start releases none: until it reads ready, and after that while a
peer it pulls from has not caught it up, as one unreachable at the bootstrap
hard timer. A peer its membership never showed, or that left it, is not waited
for. These notices wait in a queue of their own; a full one drops one
uncounted, and the relay repeats each one dropped. A session with no notice
address, no far address of it ever taken, is told to no worker. The release
has a media record of its own, beside that of a release given up.
In a test, and in a process that runs the simulated relay, the relay's
notices go to the worker their notice address names
(`media_anchor::NoticeForwarder`); an inactivity notice goes only to one whose
host asks for it (`route_hearing_silences`).

**Media record**:
What one relay session carried and how its release ended
(`b2bua::anchor::MediaRecord`): the session's name, which is the call's
incarnation as its CDR carries it, the relay pair, the instant on the
worker's clock, how it ended (`SessionEnd`), when its caller was first answered,
and each side's received and sent packets and bytes, its statistics
(`b2bua::anchor::SideStatistics`) as far as the relay knows them, a figure it
does not know left out, and how its media stood (`SideMedia`). The release ends
`released` with a report, `unreported` when the relay reports no side,
`not_held` when the relay held no session of that name, `refused`, or
`given_up` when no send was answered within the retry bound or a planned
exit's flush gave it up, an opening still awaited for its late answer
included. An opening, or a renewal of a side's keys, missed at its bound is
awaited on: it has a release of its own beside the call's when it lands
granted, or, where its call released it, once it lands refused or is given
up. That release leaves a second record of the same incarnation, whose end is the
relay's answer to it: `released`, with what the session the relay made late
carried, nothing for an opening's, or `not_held`. `not_held` has one meaning,
the relay's answer "no such session", and four causes: the relay let the
session go; an earlier send of this release, or the release before it,
reached it; the relay refused the call's opening, whose release the call
still owes; the call's release left before the opening landed. A consumer
joins the records to the CDR on the incarnation and may find several.
Releases are not openings: the releases counted may exceed
`RelayCounts::sessions_opened`, by each opening refused and each opening
or renewal missed. The invariant is one record a release: each release
counted (`RelayCounts::releases`, every answer and given up) hands one
record, counted once written or dropped (`RelayCounts::records`), so the
two are equal once the buffer is empty and always after a planned exit's
flush. A release an exit gave up in flight is recorded at the give-up,
and its late answer records nothing. The CDR never waits for the record.
The queue hands it to a bounded buffer (`MediaRelay::with_records`, 1 024
records by default) and never waits; a supervised task writes the buffer
to the sink the host gives (`MediaRecordSink`). A full buffer drops the
record, and so does a sink that refuses it or panics: each record is
counted written or dropped by its reason (`RelayCounts::records_written`,
`records_dropped_full`, `records_dropped_refused`), the first drop said at
warn, a writer's panics said at most once a minute. A planned exit's flush
waits for the records within its bound, and, when it gave commands up,
`GIVEN_UP_RECORDS` (100 ms) more at most for theirs; what is unwritten then,
and every record handed later, is counted dropped at the exit
(`records_dropped_exit`). A crash loses the records still buffered,
counted nowhere. The worker dedupes nothing (ADR-0055 §5). The runner kit's sink appends
each record as one JSON line to the file `B2BUA_MEDIA_RECORD_FILE` names
(`b2bua_runner_kit::FileMediaRecordWriter`). A worker given no sink writes
no record and counts each release all the same.

**Simulated relay**:
The media relay on the simulated fabric under the paused clock, as tests run
it: the same `media-relay` code as on real UDP. A learned side follows the
reference relay's learning window, made deterministic: of two sources of
one rank inside it, the one that sent last is held. Where it and the rtpengine
media port's relay differ, and what to rely on:
[media-relays-compared.md](media-relays-compared.md).

**Anchored call**:
A call the B2BUA holds a relay session for: allocated, both sides, in the
call's initial consult once it is routed, and released when the call ends.
The session is named from the call: its name is the call's incarnation
(`b2bua::anchor::session_name`), minted at its birth and in its creation
write, never its Call-ID alone, since a retried INVITE is born on the
`call_ref` of the call it retries and a late release of the ended call
would cut the new call's media. Every owner of the call, and every port on
the relay pair, names it alike: an allocation repeated under one name
answers the sides the relay holds for it, and any node holding the record
releases it by name, a repeated release freeing nothing.
The release is owed from the creation write: a worker given a relay writes
the anchor slot, naming the relay pair and holding no grant, into the
record of every call it consults, and the slot alone makes the release
owed (`b2bua::anchor::AnchorObligation`, which that worker registers on
`ObligationSet::with`). The relay's grant fills the slot once it answers.
A turn that panics, trips a per-call cap or runs out of budget after the
relay allocated ends the call from a record that owes the session all the
same. The birth turn whose decision ends the call unrouted clears the
slot, so its end asks the relay for nothing; a later consult of the call,
a backup's re-ask, keeps it, since the first owner may have allocated. A
release with no turn takes the limiter key's gates, which a wrong release
would cut live media past: the end a copy defers to its primary releases
the session with its wire only when that primary is read dead, confirmed
on the replication stream; the ended body met at such a verdict and the
deferred terminal evicted at the replica reap release it with the key; a
stuck poll's discharge releases it from the record as the store holds it.
Its caller side faces the a-leg, its callee side every leg the stack dials.
Each description the stack puts on a leg names the relay side facing that
leg. The record keeps each message as it left, the dialled INVITE
included, so a node that serves the call from the record, after a takeover
or a reclaim, re-sends it byte for byte (RFC 3261 §17.1.1.2). Its author's address becomes the far address of the author's side as it
crosses in the initial INVITE's exchange; inside the dialog, an offer's
address takes effect once its answer crosses in a 2xx, a provisional that
reaches the offerer reliable (RFC 3262), an ACK, or a PRACK or UPDATE
exchange. A provisional that reaches the offerer unreliable, a reliable one
the stack shows unreliable included, only previews the answer, and a refused
offer leaves the side as it was.
The anchor rides a core slot of the call record: no service's ext cap counts
it, and no service's seed or rule writes it. The slot is open to reads: a
rule's `RuleCall::ext()` shows it, and so does the call a seed runs on.
Whether a service may read it is left to the design of the media port.
The simulated relay keys a session by a `u64`: `media-anchor` draws it from
the session's name by FNV-1a, spelled out so that every anchor on the
relay, in any process, draws one id from one name. Two names share an id
by odds, about `sessions / 2^64` for a session, and then share its relay
session silently.
A worker given no media relay anchors no call (`b2bua::anchor`). Not a
message anchor (a shape's message name), nor a max-duration anchor.

**Media port**:
What a worker asks of a media relay and what the relay answers
(`b2bua::anchor::AnchorPort`), a session known by its name alone, from any
node and any port on the relay pair:

- `Open` names the session and the relay pair, with an interface and the
  security of each side. It is awaited at the call's opening and answers the
  grant, the relay's address of each side and, for a secured side, one key of
  ours a suite asked, or a refusal; a
  repeated `Open` answers the grant again. A far address stated before an
  `Open`, a repeated one included, may not stand after it: the controller
  states both sides after every `Open`.
- `Renew` names the session, a side and the security it carries from then
  on, and answers new keys of ours, one a suite, or a refusal. The side's
  address stays; it carries nothing until stated again under a new key.
- `Far` states a side's far address: stream 0, the RTP and RTCP addresses
  (the party's own `a=rtcp`, else the port above RTP, as for an `a=rtcp`
  on port 0 or at the unspecified address; none for an `a=rtcp` naming a
  domain; the RTP address when both parties state `a=rtcp-mux`), the
  direction stated for the side (`sendrecv`, `sendonly`, `recvonly`,
  `inactive`; a party at `0.0.0.0` keeps its address and receives nothing;
  before the answer, the early media direction), the side's media source,
  the side's security (the party's key and ours, or closed), and the
  commanding node's notice address, a value the host gives the worker with
  its relay.
- `learns_sources` says whether the relay can learn a side's source; a
  port that wraps another answers what the wrapped one answers, and the
  default is no.
- `Unaddressed` tells that a side's party names a domain; `Release` frees
  the session and answers its report, or that nothing was held.
- `List` answers the names the relay pair holds. `Probe`, for a test's
  leak check, answers those names and how many named sessions the relay
  granted and released over its life: the relay keeps a name only while it
  holds its session.
- `secures_media` says whether the relay takes and grants SRTP keys; the
  default is no, and a wrapping port answers what the wrapped one does. On a
  yes the worker seals the media keys of its calls' messages (ADR-0095).
- Stream slots, codec policy, ICE and DTLS
  material are declared and never set.

No command carries a step or an epoch, and no node tests locally whether
it may command a session. The release rule: any node holding a call's
record releases the call's session by name. With a healthy link one node
acts on a call at a time. Under a partition, or with a node removed while
its process lives, nothing is guaranteed: one side's end can cut the
session the other side still uses, and a session can be left held. The
relay's timeouts, and the reconciliation once it is built, clean up
afterwards.

A worker holds its relay under node values (`b2bua::anchor::RelayBounds`),
given with it (`MediaRelay::with_bounds`, which refuses a zero `open`,
`send`, `retry`, `admit_wait`, `queue_cap`, `in_flight`, `admit_pending` or
`breaker_misses`, and an `admit_pending` not below `queue_cap`, naming the
bound):

- **Admission**: a new call's opening is refused at once, before the relay
  is asked, when the command queue holds its cap of names (10 000, an
  opening still awaited counted as one: the queue's memory bound), or when
  the queue is behind: more than `admit_pending` commands wait to be sent
  (500), or one that could be sent has waited more than `admit_wait` for a
  place (200 ms: a far address that waits longer is a cut the caller
  hears), counted from its hand-over or the end of its own name's backoff,
  whichever is later. A pool kept full, or the whole queue backing off
  from a relay that answers nothing, makes commands wait; a command behind
  its own name's backoff or its own name's send in flight does not, so one
  name failing or slow alone refuses no call. Only an opening is refused: a
  call admitted always queues its far addresses and its release, and no
  command is ever dropped for room.
- **The opening's bound**, 200 ms by default, inside what the setup budget
  has left. An `Open` refused at admission or by the breaker gives the
  caller a 503 before the relay is asked: a call's first consult then owes
  nothing and queues nothing, and a later consult still owes the session an
  earlier one may have opened. An `Open` not answered by then, or refused
  by the relay, gives the caller a 503 with the session's release still
  owed. An opening not answered is still awaited, off the call, for one
  retry bound: a grant landing then is released by name, after the call's
  own release. A refusal landing then, and an opening still unanswered at the
  retry bound (logged, counted `openings_given_up`), may hide a session: it
  is released again where the call's release was handed over.
- **A renewal** has the opening's bound and breaker, and no admission. The
  session's queued statements are dropped, the one in flight is awaited
  within the bound, and nothing of the session leaves until the renewal
  settles. One not answered is awaited on as an opening is, and the session
  released if it is granted, released again if it is not and its call ended.
  Counted `renewals_granted`, `renewals_refused`.
- **The breaker**: after a run of openings missed at their own bound (3 by
  default) every opening is refused at once for a stated time (5 s), then
  one opening is tried; its answer closes the breaker, its miss opens it
  again. A refusal is an answer; an opening refused at admission, or cut
  first by the setup budget, is no miss.
- **Refusals**: every refused opening is counted once, by its reason
  (`RelayCounts`: `refused_full`, `refused_behind`, `refused_breaker_open`,
  `refused_unanswered`, `refused_budget_spent`, `refused_by_relay`), and
  logged as an episode of the relay pair's (`backend degraded`, backend
  `media-relay`, the pair its target), never a line per call.
- **The command queue**, keyed by name: per side it keeps the latest
  statement, a `Far` or an `Unaddressed`, the newer replacing the older; a
  `Release` drops its name's queued statements, and nothing is queued for
  the name after it. A name's commands leave in order, caller side, callee
  side, release; a secured side stated first leaves first.
- **The pool**: up to `in_flight` commands (16) are sent at once, at most
  one per name, the name whose oldest queued command was handed over first
  going first: a slow or hung name holds its own place only. A call costs
  three sends at least, so with a relay round trip r a worker serves about
  `in_flight` / (3 r) calls a second; past that the backlog grows until
  admission refuses new calls. Each send is a task of its own under the
  send bound (1 s): one that panics or is not answered costs its own
  command only, queued again and counted, and the dispatcher is supervised
  and started again should it panic.
- **Retry and give-up**: a failed send backs its name off (200 ms, doubling
  to 5 s), and the whole queue when no send was answered since it started,
  doubling once per round of sends. A command whose failed send a newer
  statement of its side or its name's release overtook is dropped,
  uncounted. A command still to be sent is given up, counted and left to
  the relay's timeouts at a failed send of its own once its hand-over and
  its name's first failure in a row are one retry bound (30 s) ago, and at
  any failed send once its hand-over and the relay's last answer are both
  one retry bound ago. A command waiting its turn while the relay answers is
  not given up, and a dead relay starves no name: each command is given up
  a retry bound after the later of its hand-over and the relay's last
  answer, plus a backoff and a send bound at most.
- **Readings**: `B2buaCore::relay_counts` counts the openings granted
  (`sessions_opened`), the releases by the relay's answer (reported,
  unreported, not held, refused), the releases given up, the far addresses
  and unaddressed sides given up apart, the failed sends, the panics, the
  openings refused by reason, and the media records written and dropped;
  `B2buaCore::relay_backlog` reads what waits, what is in flight, the
  openings still awaited and how long the first command that could be sent
  has waited for a place, the wait admission reads.
- **The drain's flush**: a drained worker's exit waits, within the drain's
  release flush bound, for the queue to be sent and for every opening still
  awaited, whose late grant's release is then sent, as for the limiter's
  release queue; what is left at the bound, late openings and sends in
  flight included, is given up, counted and logged, and a name whose send
  was in flight sends nothing more until that send settles. A crash loses
  the queue.

**rtpengine media port**:
The media port over an rtpengine daemon (`media-relay-rtpengine`), through
its NG control protocol on UDP, which the pure `rtpengine-ng` reads and
writes under bounds (a datagram, a depth, a count of values), over the control
channel of `rtpengine-control`. A relay session
is one relay call: its `call-id` is the session's name, its caller side the
tag `caller`, its callee side the tag `callee`. The relay's texts it reads
(`Unknown call-id`, the warning of a `delete` not found) are those of
rtpengine 26.3.1.5.

- **Opening**: an `offer` then an `answer`, both of a placeholder (the
  unspecified address, port 9). Each reply states the relay's port facing a
  side; the address is the media address of the side's interface, from the
  port's settings, since a placeholder's reply states none. An opening of a
  session the relay holds answers the same ports and sets both sides back to
  the placeholder: the engine states both sides after every opening. An
  opening waits as long as it is awaited: the relay's silence and a reply
  that is no reply of it never end it, so the breaker sees a relay that does
  not answer; the relay's refusal is a refusal.
- **Far address**: an `answer` toward the side's tag, the caller side's with
  the tags swapped; with no RTCP address, the daemon sends the side's RTCP
  to the port above its RTP's. A side stated unaddressed after an opening
  keeps no far address, as a side whose party is named by a domain has none.
  An interface the settings do not map is refused before the relay is
  asked. The relay refuses it for a session it does not hold
  (`Unknown call-id`, answered not held) and so never creates one. Every
  `offer` and `answer` carries `port latching`, `strict source` and
  `endpoint-learning`: the relay keeps a flag only for the message that
  carries it, and the key of a side until a message states that side again.
  The key is `heuristic` on each far address of a learned side, `off` on
  every other message, the opening's included.
- **Learned source**, as rtpengine 26.3.1.5 was seen to do it (userspace
  forwarding): the side takes the first source that sends after each
  message of the call, one that states only the other side or the same
  description included, and for about 3 s after the message any source
  that sends can take it and is forwarded; a source at the stated address,
  then on its IP, then on its port, takes it at once, and a source of a
  lower rank is dropped from then on. Past the window
  strict source holds the source taken, and nothing but a message moves it:
  a source taken wrongly in the window stays until the side is stated
  again. Two early dialogs behind translators that both send to the one
  relay port before the answer: which one the caller hears is not
  determined. RTCP is learned apart, from RTCP packets; a party that sends
  no RTCP gets RTCP at its stated address. A side whose stated direction
  blocks its packets is learned from them all the same. Kernel forwarding
  and a translator that rebinds during the call were not measured.
- **Payload types**: every description lists each static audio payload type
  of RTP/AVP (RFC 3551 §6), and the opening's offer each dynamic number too
  (96 to 127, RFC 3551 §3), the number alone. The relay takes a type as
  known to the call once an offer lists it and takes none from an answer;
  it forwards every packet as sent and counts a packet of a type no offer
  listed among the sender's errors, beside the datagrams strict source drops.
- **Release**: a `delete` that names no tag, at once: an opening's second
  `offer` applied past the release makes a session without the caller's tag,
  which a `delete` by that tag leaves held. Its statistics are the
  session's report: a side received what the relay received from its party
  (its tag's `stats`), and sent what the relay sent to it (`stats_out`).
  A side's RTP is what its tag's SSRCs took in, the rest of its `stats` RTCP,
  both left out at the 20 SSRCs a media keeps (`rtpengine_ng::heard`).
  The relay's table of the SSRCs it saw, one entry for every source a party
  sends from, is passed over unread, and so is the history of each SSRC's MOS; a reply whose statistics themselves
  hold more values than the reader reads is a release with no report,
  counted, unless they are no dictionary: such a reply is unreadable.
- **Dispatch**: a reply goes to the request that awaits its cookie, by the
  cookie alone; the request's own reader reads the rest.
  The reader of the replies is supervised (ADR-0051 §5): a panic of one
  datagram's dispatch drops it, counted; a run that panics is made again
  after the restart delay, counted under `rtpengine_reader`, the requests
  awaiting a reply keeping their place and the replies queuing meanwhile.
  When the control socket closes the port fails closed: every command is
  unreachable and every opening refused at once, logged once and counted,
  and the reader's handle resolves for the host to end the process.
- **List**: a `list` of at most its limit of names. A reply that holds its
  limit may be cut, and is unreachable; a list too long for a datagram gets
  no reply, and is unreachable at the send bound.
- **Cookie**: an instance tag (1 to 16 ASCII letters, digits, `-` and `_`),
  the host's boot nonce (64 bits of the operating system's random source,
  drawn at each start) and a counter. It is the one secret against a forged
  reply: the control socket binds on the control network only. A host that
  can send from the relay's address and saw one cookie of a start can
  answer that request and, the counter being the only part that changes,
  the ones that follow. The relay answers a cookie it saw in
  the last 30 s from its cache, whoever sends it, and does not apply the
  request; past that it may apply it again. So a cookie is sent again only for a retry of an equal command
  not settled, for 40 s from its first send; a session's cookies go when an
  opening or a renewal of it starts and ends, however it ends, and when its
  release is answered.
- **Relay timeout**: the daemon's RTP timeouts (`--timeout`, 60 s by default,
  `--silent-timeout` for a muted stream) are longer than the longest ring and
  the longest silent hold a deployment allows; past them the daemon lets the
  session go, and the next far address is answered not held, which ends the
  call (a relay session gone). The engine releases every session itself: the
  daemon's timeout frees only what no node holds.
- **Notices**: the port asks for none, so nothing fills the worker's notice
  inbox. A far address answered not held is how the engine learns of a session the
  relay ended on its own timeout; a call that states none goes on with no
  media.

**WebRTC session**:
A relay session of one WebRTC side (ICE, DTLS-SRTP, RTCP multiplexed) and one
plain RTP side over an rtpengine daemon (`rtpengine_control::WebrtcSession`),
the WebRTC side in either place, its descriptions read and written by
`sip_message::sdp_webrtc`. No call engine is in it, and the B2BUA opens none.
Its command sequences are those of `rtpengine_ng::webrtc`.

- **Order**: the answer to the WebRTC party's offer exists only once the daemon
  took that offer. The session's first party, called, gets the candidates once
  the daemon took its answer, so no DTLS of its own comes before. An offer after
  that holds them, for the party already stated.
- **Grant**: the plain side is stated again after the session's first
  WebRTC party, whose reply tells whether the daemon kept the WebRTC side's port
  and credentials; a later change shows at the next statement of the plain side.
- **Later offers**: the same ICE credentials, a hold or a resume; new ones, an
  ICE restart; new ones with another fingerprint or `tls-id`, another party in
  the side's place. The plain side's port stays through each.
- **Limits**: one `m=` line, of audio; one certificate; no lite agent; no ICE
  restart asked of the party, and none taken in its answer, so another party in
  the side's place offers and is not called; a new peer connection that keeps its
  certificate and states no `tls-id` is taken for an ICE restart; no candidate
  stated to the daemon, which learns the party's address from its checks; the
  daemon's callback address not stated. An opening given up before it ends may
  leave the daemon a session until its own timeouts.

**Media feature**:
The cargo feature `media` of `sip-message`, `b2bua-core`, `b2bua` and
`b2bua-harness`, off by default; `media-anchor` turns it on, and so do the
tests of `failover-harness` and of `b2bua-runner-kit`, whose own `media`
features forward it. A build
without it compiles none of the anchored call: `sip_message::sdp_anchor`,
`sip_message::sdp_codecs`, the `anchor` modules of `b2bua-core` and `b2bua`, the `Anchor` effect, the
anchor's obligation kind, `RouterCtx::anchor`, the relay parameter of
`handle_initial_invite`, `B2buaCore::spawn_anchored`, the harness's
`anchor` builder and `spawn_anchored_b2bua_core`, the failover
harness's `with_worker_anchor`, and the runner kit's
`RunnerBase::spawn_anchored`, through which a runner gives its worker the
relay it has. Each other place the engine reaches the
anchor is one call whose feature-off twin (`anchor_off.rs`) leaves what it
is handed as it is.
The three crates' public API is then that of a worker with no relay, and no
record the engine writes holds an anchor.
Unconditional, in both builds: a key of a call's ext that begins with `@`
(`b2bua_sdk::service::CORE_SLOT_PREFIX`) is a core slot. No service id
begins with it (`define_service!` refuses one), no rule's `MergeCallExt`
and no service's seed writes one, no decision is sent one, no decision's
answer writes one, no such slot of an answer defers routing, and the ext cap
counts none. The anchor's slot is one of them.
Unconditional too: the config generation pin (ADR-0076), its identity, its
source, the generation values and what the decision is handed of it.
The workspace's own runs build every member with the feature on, since
`media-anchor` asks for it. `just media-off` builds without it: it fails
first when a dependency of `sip-message`, `b2bua-core`, `b2bua` or
`b2bua-harness`, dev-dependencies included, or a normal or build
dependency of `failover-harness` or `b2bua-runner-kit` turns the feature
on; then it checks and tests the three engine crates alone, lints the
four, and lints the libraries of the failover harness and the runner kit
in a run of their own.
`just api-off` diffs the public API of the engine's crates built without
the feature against `origin/develop`'s.

Not built for an anchored call:

- a domain in `c=` (RFC 4566 §5.7): the stream is moved onto the relay, no
  far address is stated, and `RelayAnchor::unaddressed` counts it;
- more than one stream: the first audio stream on a port other than 0 is
  anchored, every other one is put on port 0;
- a description other than the session's: an `early-session` part (RFC
  3959), a second description beside the first and one in a failure
  response cross with their author's address; so does one under any
  disposition but `session`, unless ADR-0054 §3 refuses its request;
- a re-INVITE refused after a provisional not sent reliably previewed an
  answer: the refused stream stays on the offerer's dialog, at port 0;
- ICE: `a=candidate` and `a=remote-candidates` ride as written;
- `a=rtcp-mux` (RFC 5761) toward the parties: the descriptions the stack
  rewrites keep the attribute, while the relay takes RTCP on its own RTCP
  ports;
- an exchange inside an early dialog (UPDATE, PRACK) of a fork that a
  masking policy shows the caller under the tag of another fork: it moves
  the fork the caller's dialog showed last.

An anchored call's relay session is left held, with no release, when:

- the node stops between the allocation and the call's first commit, and
  no backup holds the call's creation write: no record of the call is
  left;
- a call born on a worker given no relay is re-asked by one given a relay,
  whose consult allocates and then trips a per-call cap: the record it ends
  from carries no slot;
- a record carrying the slot ends on a worker given no relay: that worker
  registers no anchor obligation, so nothing is released;
- the worker's release is given up: its own sends failed for a retry
  bound, or the relay answered no send for a retry bound once it was
  handed over a retry bound ago, or a drain's flush bound ended with it
  queued, or the worker crashed with it queued;
- an opening missed at its bound is applied after the release sent at the
  retry bound, after a drain's flush bound gave it up, or after its worker
  stopped.

A far address or an unaddressed side given up
(`RelayCounts::statements_given_up`) leaves a side the relay was never
told: its party's media is not heard until the call's next description
states that side again.

A worker's opening is awaited by the call's turn and its other commands
leave through its command queue, after the opening: on the in-process
relay its allocation reaches the relay before its own release of that
session, but for an opening missed at its bound, released again once it
lands. Two nodes' commands are not so ordered: a node
whose endpoint leaves the slice just after it sent an allocation may have
it reach the relay after the release the node that took the call over sent
at the call's end; a takeover copy's re-ask allocates inside its consult
and only then reads that the call's primary wrote the call again, so its
allocation may follow the release that primary sent at an end it reached
meanwhile; and a relay reached over a network orders not even one node's
commands. Such a late allocation leaves a session no record owes.

A node that no longer owns a call, its endpoint removed from the slice
while its process lives or partitioned from the node that took the call
over, can release by name the session that node holds, and so cut the
media of the call it serves: any end of the call the old node reaches,
the refusal of a decision that returns to it or its stuck discharge among
them, releases the session as on the node that owns the call. No node can
tell locally that it still owns a call. The hazard is reached on a forced
removal of a live process's endpoint or on a partition, not on a graceful
rolling restart: a terminating endpoint stays in the slice until its
process is gone (ADR-0031). The release rule above accepts it.

The call whose session was so cut ends at its next far address, answered
not held (a relay session gone); a release sends no notice. A session no call owns is
reclaimed on a relay whose host delivers its silences (Notice inbox), by the
node its notices go to; the reconciliation that releases a session no node
knows is still to come.
