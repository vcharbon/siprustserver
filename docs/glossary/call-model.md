# Call model vocabulary

Full definitions of the terms [CONTEXT.md](../../CONTEXT.md) indexes under "Call model vocabulary".

**Attempt** (ADR-0042, `Call.attempts`):
One routing answer that dials and the destination legs it dials: the initial
route (dialled by the core or by the service its routing deferred to), a
setup failover, an established call's reroute, a transfer target. Each has a
**cause**, the decision ordinal it opened under, its legs, the ring deadline
its answer states, and once ended an **outcome**: answered, failed (every leg
ended), superseded (the next attempt opened while its legs were still being
cancelled), call ended, or refused (admission refused its route; it dialled
nothing). An attempt with a leg still ringing stays open beside the next. A
dialled leg names its attempt; a media leg names none.
_Avoid_: "attempt" for a retransmission or a re-send (a **rung** of a
**ladder**); "try"; "route" alone for the attempt (the route is its answer).

**Ring deadline** (`no_answer_ms`, `TimerType::NoAnswer`, leg scope):
How long a dialled leg may ring unanswered: its attempt's statement, run
from the first 180–189 the leg's INVITE draws, to the millisecond, and held
inside that INVITE's transaction bound. A leg answered or failed before any
18x never arms it; a later 18x, on any of its early dialogs, does not move it.
The restore of a call sends again the INVITE of an unanswered leg with no
provisional on record; the callee repeats his latest one (RFC 3261 §17.2.1),
and an 18x arms the deadline then. A leg whose INVITE drew another provisional
that opened a dialog is not sent it again: it runs the deadline from its INVITE
inside the core, its ring state staying `Ring::Silent`, until it takes an 18x.
_Avoid_: "no-answer timeout" for the time since the INVITE (that is the
**setup** deadline's, or a service's own watchdog).

**Timer scope** (ADR-0042, `TimerScope`):
What a timer guards, and so when it dies: the call, an attempt, a leg, a
retransmission obligation, or the call's setup (`Setup`, the **setup**
deadline's, over while any leg holds a confirmed dialog, a media server's
included, and once the call is terminating). Leaving
the scope retires every timer of it, with no rule cancelling one. A timer is
named by its type and its scope (`TimerKey`) and armed under the call's next
**generation**; a fire the ledger does not hold under that generation, or
whose scope ended whatever the ledger holds, is stale and reaches no rule, so
no rule re-checks for a stale ledger (ADR-0055 §10).
_Avoid_: "timer id" (there is no string name); "cancel" for what a scope's
end does (it **retires** the scope).

**Terminating timeout** (`TimerType::TerminatingTimeout`, `TERMINATING_TIMEOUT_MS`):
The call-scope backstop armed when the call enters `Terminating`, and again on
each BYE it sends while terminating: 32 s, SIP Timer H/J, past which no
legitimate BYE or 2xx retransmission lands, or the end of a possibly confirmed
caller dialog's hold when that is later. When it fires, every leg still
unresolved is forced terminal, so the call reaches `Terminated` and is removed
with its CDR and its replication delete.
_Avoid_: "safety timer" alone (the call reaper's sweep is another net).

**A-leg** / **B-leg**:
The leg facing the caller (`LegKind::A`, leg id `a`), which this B2BUA answers
as UAS, and a leg toward a called party (`LegKind::Destination`), which it
dials as UAC.
_Avoid_: "inbound leg" / "outbound leg" (they collide with transport
direction).

**Leg kind** (`call::LegKind`, read via `call::helpers::leg_kind`):
The role of a leg: `a`, `destination`, `media` or `transfer-target` (the
leg a REFER dials). A leg with no stated kind is `a` when its id is `a`, else
`destination`.

**Media leg** (`LegKind::Media`):
A leg this B2BUA dials as UAC toward a media server (an MRF) to broker SDP and
exchange control bodies, such as MSCML over INFO. It names no attempt and is
**unadopted**, so the generic relay rules never reach it; it is reaped like
any leg.
_Avoid_: "MRF leg" for the role (MRF names the server).

**Adopted leg** / **Unadopted leg** (`Leg.adopted`, `call::helpers::is_adopted`):
Who drives a leg's in-dialog signalling. The generic relay, keepalive and
failover rules own an adopted leg; only the service that created an unadopted
leg reaches it, through explicit leg actions. A media leg and a transfer
target not yet realigned are unadopted unless the flag says otherwise; every
other leg is adopted. Adoption is not peering: a destination leg is adopted
from its creation, before any merge.

**Active peer** (`Call.active_peer`, `call::helpers::peering`):
The one pair of legs the call bridges at an instant, or none. Merge and split
re-point it across the call's legs; it is never a set, so two pairs are never
bridged at once.
_Avoid_: "peers" for the leg collection.

**Config generation** (`b2bua::config_generation::ConfigGenerationId`,
`b2bua::generation_source::ConfigGenerationSource`):
One whole, validated, immutable configuration a node holds beside others. Its
identity is 64 bits, opaque to the engine and the same on every node that
holds it; the embedder names it and gives the node a source of them through
`B2buaDeps::generations`.
_Avoid_: "version"; "gen" (a boot's epoch on a watermark).

**Pin** (of a config generation, `config_generation::pinned`):
The generation current when a call was created, written into the core slot
`@generation` of its record before the creation write. It replicates with the
call, so every node that serves the call reads the same one, and no service,
rule or decision writes it. A node given no source pins nothing and its
records carry no slot (ADR-0076). A node that does not hold a call's pinned
generation ends the call cleanly, a CDR event naming `generation-missing`,
and counts it (ADR-0076 §6).

**Generation values** (`b2bua::config::GenerationValues`):
The fields of `B2buaConfig` a call reads under its pin, on whichever node
serves it: what a deployment states of the calls it treats (its relay and
release policy, its services' parameters). Each node composes a generation's
whole configuration once, from its own node values and these.

**Node values**:
Every other field of `B2buaConfig`: what a node binds, bounds and times. Never
pinned; a field whose kind is in doubt is one (ADR-0076 §5).
