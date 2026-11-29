# Agent media vocabulary

The media of a scripted agent in `scenario-harness` and the canonical call that uses it. Index:
[CONTEXT.md](../../CONTEXT.md). The commands: [harness-layers.md](../testing/harness-layers.md).

**Agent media**:
A scripted agent's media, reached as `Agent::media`: one player bound through the run's media
view at an even RTP port of the agent's address (RFC 3550 §11), watched by the run's ledger of
refused sends; the session descriptions the agent states, which name that address, and those it
takes from the far party; what it says and what it heard. It sends only while the descriptions in
force let it: its own states a sending direction and the far party's a receiving one (RFC 3264
§6.1), as answerer from its answer's send, as offerer from the answer's receipt (§8.3.2), never
after its call's BYE. A later call restarts its stream, a new RTP session (RFC 3550 §8). An agent
that does not ask binds nothing.
_Avoid_: "talker", the retired paced sender.

**Own clip**:
The reference clip (`media_harness::reference_clip`) an agent's media says unless the test tells
it otherwise: the clip of the agent's name (alice's, bob's, charlie's) when no other agent of the
run says it, else the first clip no other agent says. What a listener of the agent is judged
against at the run's end, whatever the agent was told to say.

**Media variant**:
The canonical call with media, `callflow::Call::with_media` (`B2buaScene::call().with_media()`):
each party binds its agent media and states its own description; the callee says its own clip
from its answer, the caller from the answer's receipt; before the BYE the call goes on until each
heard one clip of the other, then both fall silent and what they sent is delivered; and `finish`
asserts, unasked, the listener judgement of each, the ledger and the media rules. A test of a
B2BUA anchored on a relay uses it by default.
_Avoid_: "media call", which says nothing of the judgement.

**Listener judgement**:
The check at a run's `finish` (and in `Harness::media_gate_failure`, in the Drop backstop of a run
never finished, and in `finish_collecting`, which returns it as a gating finding of rule
`listener-heard`) that a listener declared with
`AgentMedia::hears` heard, in the call it was declared in, its speaker's own clip by the
classifier (`media_harness::classify`), or no audio when the speaker never spoke in its own. What
a listener heard in a call runs to the start of its next. A failure names each listener judged
wrong, the call and what it heard.
