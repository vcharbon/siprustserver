# Appendix: A capture's media plane is decided by its signalling

The decision part: [ADR-0077](../0077-a-captures-media-plane-is-decided-by-its-signalling.md).

## Forks and retries

The chain (§6) is the hops where an initial INVITE was seen, in time order, and each step is
read between two consecutive hops. A fork, or a serial retry, puts its branches next to each
other in that order: the step between two sibling branches is no step of the call, and
nothing in the chain says so.

- **One branch states a description** (the usual fork: one callee answers, the others ring and
  are cancelled). The step between the siblings compares the answered callee's exchange with
  a branch whose offer nothing answered: no exchange is in force there, so no pair is
  derived from it. The sibling without a description adds no address to the call. The
  verdicts are not changed.
- **Two branches state descriptions** (early media from two callees, or two answers). When the
  element offers each branch a port of its own, the step between the siblings reads as a relay:
  it pairs the first callee's address with the port the element offered the second. The first
  callee's address then reads as a port of an element: its own packets screen as invented and
  the element's copies toward it as dropped, so that callee's stream is unfit and the copy fit
  with notes. Taking each branch's step from the hop that forked it does not fix it alone: the
  element's description toward the caller then pairs with both branches' ports, and the later
  pair ends the earlier. A correct reading pairs the description toward the caller with the
  branch whose early dialog it answers (its To tag), which the chain does not read; an
  element that changes the tags leaves no To tag to read it by.
- **A serial retry whose failed branch stated a description.** The element dials a first
  callee, who answers early (a 183 with a description) and then fails (a 486); the element
  then dials a second callee, who answers. The failed branch's early answer stays the
  exchange in force at its hop, and the second branch's hop follows it in the chain: the step
  between them reads as a relay and pairs the first callee's address with the element's port
  toward the second, as for two forked branches.

A verdict on a call with two branches that state descriptions, forked or retried, is not to
be trusted. The call's `media` section in the flows document still holds every stream and
its figures.

## Copies and the sessions

An exchange a hop copies from the hop it was dialled from (§6) is read once, in that hop's session,
at the earliest capture instant of each of its messages: the caller's offer as the near hop saw
it, the callee's answer as the far hop did. Tests hold each half
(`crates/sip-pcap/src/media/tests/`): a callee sending 2 ms after its answer, which a proxy
forwards in 7 ms, is fit; a proxy between the caller and a relay copies the relay's port,
which, read on both hops, two live sessions would state at once (`pass-through/shared`); an
element that copies the first exchange and relays the next is paired from the second. A proxy
behind a relay that forks dials each branch from the hop it took the INVITE on: the later
branch's hop copies that forking hop, where its early dialog not in force stands aside, not the
earlier branch's hop; read as a session of its own, it would state the relay's port beside the
forking hop's (`pass-through/shared` on the winning branch's stream), and the relay's pairs
are those one branch alone gives.

Copies are matched in order between consecutive hops by their offered stream and their
outcome. Two hops that state the same addresses for two exchanges that are not the same (a
far hop's own re-offer repeating a stream the near hop stated) read as a copy: the far one's
messages then move the near one's instants earlier, never later than the capture saw them.

## A start the capture misses

A hop with no initial INVITE in the capture has no caller to name, so its statements have no
author, and the first exchange it shows may be a re-INVITE's: an answer there is not the
call's, and a stream's `after_answer_us` is absent rather than measured from it. A 2xx whose
INVITE the capture lost reads as an offer the ACK would answer; without an answering ACK no
exchange of that hop is ever answered, and nothing of its media is judged against the
signalling. What the rules against the media itself find (numbering, timing, markers, RTCP)
is judged on every packet.
