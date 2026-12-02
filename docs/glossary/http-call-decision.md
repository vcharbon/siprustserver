# HTTP call-decision adaptation

Full definitions of the terms [CONTEXT.md](../../CONTEXT.md) indexes under "HTTP call-decision adaptation".

The vocabulary for the external decision layer (the HTTP decision backend, or the
in-process scripted adapter in tests) that tells the B2BUA *how to treat a call*,
the substrate for numbering-plan services. The decision request carries the
inbound call context (R-URI, From/To, all non-structural `X-*` headers, body);
the response is a **call treatment**. See [ADR-0017](../../docs/adr/0017-http-call-treatment-and-header-ownership.md).

**Call treatment**:
The single outcome the decision layer returns for a call, at *any* hop. The
initial decision and every failover hop draw from the **same** closed set:
**route** (bridge to a destination, with header/identity rewrites), **redirect**
(emit a 3xx to the caller with a Contact list), **reject** (a final failure
response the layer authors, with code, reason-phrase and extra headers), and **relay**
(pass the last attempted b-leg's actual failure response back to the caller
verbatim). One enum, reused by the new-call and failure callbacks, so "all the
info of how to treat the call" is one vocabulary.
_Avoid_: separate outcome sets for new-call vs failover (they are unified);
"terminate" (a fixed-486 path; say per-call **reject**/**relay**).

**Header ownership**:
For each SIP header on a B2BUA-authored message, exactly one of two parties is
its author: the **decision layer** (HTTP) or the **core engine** (B2BUA). The
matrix, for a normal service: the decision layer owns the **From** and **To**
*URIs* (the numbers) but **never the tags**; it owns **Contact** *only* on a
**redirect** (302) response (the redirect targets); it freely *adds*
non-structural headers (PAI, PANI, any `X-*`). The core engine always owns the
**tags**, **Via**, **CSeq**, **Call-ID**, **branch**, **Max-Forwards**, and
**Contact** on every non-302 message. From/To URI and 302-Contact are the only
fields that flip to HTTP ownership for a normal service.
_Avoid_: letting the flat header-update map rewrite a **structural** header
(From/To/Via/CSeq/Call-ID/Contact). The map only *appends*; structural rewrites go
through typed identity fields, and tags are never HTTP-settable.

**Reroute plan** (the carried failover list):
The ordered remainder of destinations (plus the **on-exhausted** behaviour) a
call still has to try, stashed by the decision layer inside the call's opaque
**callback context**, the field the platform treats as a token it round-trips
untouched. On a b-leg
failure the failure callback pops the head, returns a **route** to it, and
re-stashes the tail; on an empty list it returns the plan's **on-exhausted**
**call treatment** (a **reject**, **relay**, or **redirect**). Because the plan
rides the *existing* opaque callback-context string (and `ext`), it is
serialised and replicated with the call for free (no new wire field, no
positional-codec change, ADR-0008), so it survives failover by construction.
_Avoid_: a structured top-level "routes" field on the call (would be a new
replicated field); parsing the callback context anywhere but the decision layer
(the platform keeps it opaque).

**Sequential attempt reading** (a reroute plan, as a capture shows it):
Why each attempt of a captured sequential chain handed over to the next: the
callee's final (busy, redirect, an external status), or the platform's own
give-up by CANCEL, the **no-answer** timer on an attempt that rang (its dwell
from the first 180–189) and the **no-provisional** timer on one that did not
(from its INVITE). A cause the vantage does not state is refused, never
minted (`ts/pipeline/src/chain-reading.ts`).

**Message kind** (`call::message_kind::MessageKind`):
The messages a decision names for a statement or an advertisement, on one face
of the B2BUA or on both: the requests of a method, the dialog-creating INVITE
(no To tag) apart from a re-INVITE; or the responses to such a request by
status, one class, one code or every final. A request kind names a method the
stack sends in a call, a response kind the answers to any method received in a
call but ACK and CANCEL; a method compares case-sensitively. A statement by
kind applies after the call's wider scopes; an advertisement by kind replaces
the face's halves it states, only on the INVITEs the stack mints or relays and
the 2xx to an INVITE.
A call holds at most 16 entries in a list (`KINDS_MAX`), each able to apply to
a message; the fold of a decision leaves the others out and reports them.
_Avoid_: message class (the relay policy's static entry in `sip-message`, the
same vocabulary for a deployment).

**Rewrite point** (`B2buaConfig::outbound_rewrite`, `b2bua_sdk::rewrite`):
The embedder's pure function every message a call sends is handed as it is
about to leave, after the stated headers, with the call, the pinned
configuration, the leg and face, the kind, the provenance and the leg whose
message it carries forward (`from_leg`). It answers header edits and notes; the
edits are applied all or none under the stack's own write checks, and a
discarded set leaves the message as built, noted `rewrite_discarded`. ADR-0075.
_Avoid_: hook, filter, manipulation.
