# E2E checks as post-call audit over canonical anchors

A check of a test case is evaluated after the call, over the recorded trace, and reported as a verdict
beside the RFC findings. No agent evaluates a check while the call runs, so a check cannot change the
flow. What must change the flow belongs to the callflow shape.

A check names its message as `<agent>.<anchor>`. An anchor is a name of one project-wide vocabulary
(`initialInvite`, `reInvite`, `answer`, `bye`, …) that each callflow shape publishes for the messages
it produces. Anchors are per agent. After a reroute the second callee's INVITE is
`bob2.initialInvite`. Because a check names an anchor and no step number, one set of checks serves
every shape that publishes its anchors. Adding an anchor changes the vocabulary for every shape.

- An anchor the shape does not publish is refused when the case is loaded.
- A selector that matches no recorded message fails, unless its block is optional.
- No infra shape brings a check of its own. A case that cares which address a message came from
  states it.

The simulated and the real run give the same verdict, and identity checks (From, asserted identity,
Diversion) are written once.

## Rejected

- **Assertions by the called party during the call.** They could stop a call early, but they make
  the two clocks behave differently and repeat the audit.
- **Anchor names free per shape.** Sharing a check would depend on two authors choosing one word, and
  nothing could be checked at load.
- **A method and an occurrence number as the selector.** Harder to read, and it breaks when a shape
  gains a message.
