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
heard.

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
Its caller side faces the a-leg, its callee side every leg the stack dials.
Each description the stack puts on a leg names the relay side facing that
leg. Its author's address becomes the far address of the author's side as it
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
Anchors that share a relay draw their sessions' relay ids, which are `u64`s,
from a hash of their instance tokens: they hold sessions apart by odds,
about `2 * sessions / 2^64` for a pair, not by guarantee, and two anchors
that draw one id share its relay session silently. A session name the relay
keys on, as a production relay gives, is left to the same design.
A worker given no media relay anchors no call (`b2bua::anchor`). Not a
message anchor (a shape's message name), nor a max-duration anchor.

**Media feature**:
The cargo feature `media` of `sip-message`, `b2bua-core`, `b2bua` and
`b2bua-harness`, off by default; `media-anchor` turns it on. A build without
it compiles none of the anchored call: `sip_message::sdp_anchor`, the
`anchor` modules of `b2bua-core` and `b2bua`, the `Anchor` effect, the
anchor's obligation kind, `RouterCtx::anchor`, the relay parameter of
`handle_initial_invite`, `B2buaCore::spawn_anchored` and the harness's
`anchor` builder. Each other place the engine reaches the anchor is one call
whose feature-off twin (`anchor_off.rs`) leaves what it is handed as it is.
The three crates' public API is then that of a worker with no relay, and no
record the engine writes holds an anchor.
Unconditional, in both builds: a key of a call's ext that begins with `@`
(`b2bua_sdk::service::CORE_SLOT_PREFIX`) is a core slot. No service id
begins with it (`define_service!` refuses one), no rule's `MergeCallExt`
and no service's seed writes one, no decision is sent one, no decision's
answer writes one, no such slot of an answer defers routing, and the ext cap
counts none. The anchor's slot is one of them.
The workspace's own runs build every member with the feature on, since
`media-anchor` asks for it. `just media-off` builds without it: it fails
first when a dependency of `sip-message`, `b2bua-core`, `b2bua` or
`b2bua-harness`, dev-dependencies included, turns the feature on; then it
checks and tests the three engine crates alone and lints the four.
`just api-off` diffs the public API of the engine's crates built without
the feature against `origin/develop`'s.

Not built for an anchored call:

- a domain in `c=` (RFC 4566 §5.7): the stream is moved onto the relay, no
  far address is stated, and `RelayAnchor::unaddressed` counts it;
- more than one stream: the first audio stream on a port other than 0 is
  anchored, every other one is put on port 0;
- ICE: `a=candidate` and `a=remote-candidates` ride as written;
- a party's own `a=rtcp` port: the relay sends RTCP to the port above RTP;
- an IPv6 far address on an IPv4 relay;
- a multipart dialled INVITE, which leaves as it is;
- forking: the last fork's description gives the callee side's far address.

An anchored call's relay session is left held, with no release, when:

- the initial turn panics after its consult allocated, on the same route as
  the route's limiter admit;
- the poll watchdog reads the initial turn stuck after its consult
  allocated: the discharge ends the call from a record that holds no grant;
- the node stops between the allocation and the call's first commit;
- the setup budget runs out between the allocation of the session's two
  sides: side A stays held;
- the re-ask of an undecided call allocated, and the call's primary wrote
  meanwhile: the re-ask's result is dropped with its grant;
- a turn allocated and tripped a per-call cap on a record that already
  holds another session's grant (a primary that tripped and stopped, then a
  backup's re-ask): the record keeps its own grant, and the turn's session
  is dropped;
- a copy ends the call and defers its end to the primary: that turn runs no
  callouts.

Nothing reclaims a session so left: no one reads the relay's inactivity
notice.
