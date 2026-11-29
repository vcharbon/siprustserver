# Appendix: A capture's media plane is decided by its signalling

The decision part: [ADR-0074](../0074-a-captures-media-plane-is-decided-by-its-signalling.md).

## Forks

The chain (§6) is the hops where an initial INVITE was seen, in time order, and each step is
read between two consecutive hops. A fork puts its branches next to each other in that order:
the step between two sibling branches is no step of the call, and nothing in the chain says so.

- **One branch states a description** (the usual fork: one callee answers, the others ring and
  are cancelled). The step between the siblings compares a callee side that states addresses
  with one that states none: it is no relay and no copy, so no pair is derived from it. The
  sibling without a description adds no address to the call. The verdicts are not changed.
- **Two branches state descriptions** (early media from two callees, or two answers). When the
  element offers each branch a port of its own, the step between the siblings reads as a relay:
  it pairs the first callee's address with the port the element offered the second. The first
  callee's address then reads as a port of an element: its own packets screen as invented and
  the element's copies toward it as dropped, so that callee's stream is unfit and the copy fit
  with notes. Taking each branch's step from the hop that forked it does not fix it alone: the
  element's description toward the caller then pairs with both branches' ports, and the later
  pair ends the earlier. A correct reading pairs the description toward the caller with the
  branch whose early dialog it answers (its To tag), which the chain does not read.

A verdict on a call with two branches that state descriptions is not to be trusted. The call's
`media` section in the flows document still holds every stream and its figures.

## Copies and the sessions

A hop that is a copy of the one before it (§6) is read into no session: the session holds the
near hop's messages, at the instants the near hop saw them. A test holds that a copy leaves its
own hop out and nothing more (`crates/sip-pcap/src/media/tests/chain.rs`): reading a whole leg
out because one of its hops is a copy leaves a proxied call with no session at all.

The near hop sees the callee's answer last. When the callee's first packets leave between its
answer at the far hop and the answer's copy at the near hop, the session does not hold the
answer yet: the callee's stream screens unfit, `media-lifetime/before`, though
the callee sent after it answered. A proxy that takes 7 ms to forward the answer and a callee
that sends 2 ms after answering show it. Reading each message at the earliest hop of the copy
chain that saw it would not.
