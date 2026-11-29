# Media relay vocabulary

Full definitions of the terms [CONTEXT.md](../../CONTEXT.md) indexes under "Media relay vocabulary".

**Media relay**:
What forwards a call's media datagrams between the call's two far parties.
It reads no byte of a datagram, so any codec, SRTP and RTCP (RFC 3550) pass
alike. `media-relay-core` holds its arithmetic, sans-IO: commands, datagrams
and time come in as arguments, decisions go out as values. `media-relay` is
the task that binds its ports on a `SignalingNetwork`, feeds the core and
sends what it decides.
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
party, what it sent to it, and what it dropped, by reason.
_Avoid_: "leg" (the call model's), "peer" (an HA node).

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
(RFC 3605, any IP) or the RTP port plus one. A relay side hears its party
only from this address and sends to it; a changed far address takes effect
at the next datagram, and the same one stated again changes nothing. A far
address on one of the relay's own IPs, whatever its port, is refused, since
the relay would send into itself, and so is one on port 0, a disabled stream
(RFC 3264 §5.1).

**Strict source**:
A relay port dropping, and counting on its side, every datagram whose source
is not exactly its side's stated address of the port's component: another
port of the stated IP, the former address after a change, and the party of a
released session on a reused pair are all foreign. Before its far address is
stated a side hears no one, and those datagrams are counted apart. A party
behind an address translator, whose source is not its stated address, is not
heard. What it costs at a call's start: a callee sends from its answer, and
its first packets reach the relay while that answer reaches the element
that states the callee's address to it; those the relay reads before then
are dropped, the first packet at most where media and signalling take the
same hop.

**Inactivity notice**:
What a relay session raises once when the relay forwarded none of its
datagrams, RTP or RTCP, for the configured inactivity time. A datagram
dropped, for any reason, is no activity, so a session with a side never
stated raises its notice while the other side's party sends. A datagram read
at the instant the notice is due may be forwarded after it: the notice
stands. The session stays, and forwards, until its controller releases it.

**Simulated relay**:
The media relay on the simulated fabric under the paused clock, as tests run
it: the same `media-relay` code as on real UDP.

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

**Media feature**:
The cargo feature `media` of `sip-message`, `b2bua-core`, `b2bua` and
`b2bua-harness`, off by default; `media-anchor` turns it on, and so do the
tests of `failover-harness`, whose own `media` feature forwards it. A build
without it compiles none of the anchored call: `sip_message::sdp_anchor`,
the `anchor` modules of `b2bua-core` and `b2bua`, the `Anchor` effect, the
anchor's obligation kind, `RouterCtx::anchor`, the relay parameter of
`handle_initial_invite`, `B2buaCore::spawn_anchored`, the harness's
`anchor` builder and `spawn_anchored_b2bua_core`, and the failover
harness's `with_worker_anchor`. Each other place the engine reaches the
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
Unconditional too: the config generation pin (ADR-0073), its identity, its
source, the generation values and what the decision is handed of it.
The workspace's own runs build every member with the feature on, since
`media-anchor` asks for it. `just media-off` builds without it: it fails
first when a dependency of `sip-message`, `b2bua-core`, `b2bua` or
`b2bua-harness`, dev-dependencies included, or a normal or build
dependency of `failover-harness` turns the feature on; then it checks and
tests the three engine crates alone, lints the four, and lints the
failover harness's library in a run of its own.
`just api-off` diffs the public API of the engine's crates built without
the feature against `origin/develop`'s.

Not built for an anchored call:

- a domain in `c=` (RFC 4566 §5.7): the stream is moved onto the relay, no
  far address is stated, and `RelayAnchor::unaddressed` counts it;
- more than one stream: the first audio stream on a port other than 0 is
  anchored, every other one is put on port 0;
- ICE: `a=candidate` and `a=remote-candidates` ride as written;
- a stream's direction (RFC 3264 §6.1): each `Far` states it, and a party
  at the unspecified address as receiving nothing, but the simulated relay
  forwards both ways whatever it states;
- `a=rtcp-mux` (RFC 5761): a party's own `a=rtcp` is its RTCP address, else
  the port above RTP;
- an IPv6 far address on an IPv4 relay;
- a multipart dialled INVITE, which leaves as it is;
- forking: the last fork's description gives the callee side's far address.

An anchored call's relay session is left held, with no release, when:

- the node stops between the allocation and the call's first commit, and
  no backup holds the call's creation write: no record of the call is
  left;
- a call born on a worker given no relay is re-asked by one given a relay,
  whose consult allocates and then trips a per-call cap: the record it ends
  from carries no slot;
- a record carrying the slot ends on a worker given no relay: that worker
  registers no anchor obligation, so nothing is released;
- a worker given a relay drains and exits with releases still queued for
  the relay: the drain flushes the limiter's queue only.

One node's commands, its allocations included, enter the in-process relay's
one inbox in the order the node sent them, so its own allocation never
reaches the relay after its own release of that session. Two nodes'
commands are not so ordered: a node whose endpoint leaves the slice just
after it sent an allocation may have it reach the relay after the release
the node that took the call over sent at the call's end; a takeover copy's
re-ask allocates inside its consult and only then reads that the call's
primary wrote the call again, so its allocation may follow the release
that primary sent at an end it reached meanwhile; and a relay reached over
a network orders not even one node's commands. Such a late allocation
leaves a session no record owes.

A node that no longer owns a call, its endpoint removed from the slice
while its process lives or partitioned from the node that took the call
over, can release by name the session that node holds, and so cut the
media of the call it serves: any end of the call the old node reaches,
the refusal of a decision that returns to it or its stuck discharge among
them, releases the session as on the node that owns the call. No node can
tell locally that it still owns a call. The hazard is reached on a forced
removal of a live process's endpoint or on a partition, not on a graceful
rolling restart: a terminating endpoint stays in the slice until its
process is gone (ADR-0031). A relay that ignores a release older than the
session's latest allocation, and an allocation older than its latest
release, would close the hazard and the late allocation above; no command
carries the step it would need, and none is built.

Nothing reclaims a session so left: no one reads the relay's inactivity
notice.
