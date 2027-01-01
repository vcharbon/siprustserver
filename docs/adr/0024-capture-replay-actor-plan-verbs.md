# Capture-replay verbs in the actor plan: one executor for every lane

The actor executor runs every declarative call: hand-written scenarios, load and captured calls, on
every lane. Tools that start from a capture produce an `ActorCall`. The load lane has no imperative
call body.

- **Goals emit from a captured message, except what the stack owns.** 100 Trying, ACK, the 487 that
  answers a CANCEL and PRACK are always the stack's own. A captured `RAck` cannot match the live
  dialog (RFC 3262 §7.2), so a PRACK is never replayed from its template.
- **A scripted actor never answers by policy.** A request that a remaining step expects waits for that
  step. Any other request is answered as the RFC asks and recorded, so a divergence always shows.
- **Receiving steps read the shared observed state.** Only the reactor takes datagrams.
- **The plan carries its deviations**: a CSeq pattern, a delayed automatic answer, an immediate 100
  Trying, the waivers of its findings, and a policy that may accept a stated substitution. Each
  acceptance is recorded. A failed call is audited too, and its findings never change its class.
- **Two lanes agree when their normalized reports are identical.** The projection names roles in place
  of addresses, folds retransmissions and orders by cause.
- **One actor holds one dialog.** A captured party with several becomes several actors.

One executor means that reactive answers, obligations, settling and waivers behave the same for every
kind of plan.

## Rejected

- **An imperative body for hard cases.** A second engine that drifts from the first.
- **A replay executor of its own.** It writes reactive answers and settling again.
- **Receiving steps that read the transaction themselves.** They block the reactor or race it.
- **Automatic answers fixed per kind of lane.** The lanes would then emit different messages.
