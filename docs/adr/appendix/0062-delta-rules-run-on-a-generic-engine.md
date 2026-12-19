# ADR-0062 appendix: the readings, the stack-owned values and outcomes, a placement

The lists and the worked scenario behind
[ADR-0062](../0062-delta-rules-run-on-a-generic-engine.md), under the ADR's item numbers.

## 3. The readings

The engine's readings of a probe: a header's items and their set delta, their provenance, the
message a probe rides, name-addr identity (RFC 3261 §19.1.4), value forms, status sets, the run
facts of the probe's leg, and the cell's document reading (ADR-0061).

## 5. The stack-owned values and outcomes

The values an RFC makes the sending stack's own, one row each: Via, Call-ID, the CSeq number,
the From and To tags, Max-Forwards, RSeq, RAck, Content-Length and the multipart boundary.

The outcomes an RFC leaves to the sending stack or to arrival order, one row each: a final in
place of a 100 to a BYE or CANCEL (RFC 3261 §17.2.2); a CANCEL past the 2xx, or a BYE onto an
early dialog a CANCEL ends, not relayed (§9.1); a 2xx reaching the caller ahead of her crossing
CANCEL (§9.2); a 481 to a round past the leg's release (§12.2.2, §15.1); the answer to a
transaction open at its leg's release (§15.1.2); a REFER's outcome reported after a progress
NOTIFY (RFC 3515 §2.4.5); the answers of a teardown whose two BYEs cross on a leg, each BYE
answered 2xx by the system itself, and its BYE onto a leg its party released (§15, §15.1.2).
Two BYEs cross where the later leaves before the final to the earlier, where the document states
one, and inside the earlier's transaction (64·T1 on the document's instants; a document with no
instants crosses nothing). A leg is released by its party's BYE where a 2xx, a 481, a 408 or no
final answers it (§15.1.1), or where that final is the system's own answer on a crossed leg and
the run answers it 2xx alone. The system's BYE onto a released leg is the first that leaves after
the release and the crossing BYE and before the system's final to the crossing BYE, one a leg; a
later one is owed to another dialog. The run holds the release only where the leg's party sent
the call's first BYE on the run's one clock: the system handled that BYE before any other, so no
BYE onto the leg was owed. A 200 no step claimed is the answer only where no step of its leg
took a final to that BYE. A property test draws correct teardowns of two or three legs and
mutations of each.

The rows' fixtures use 555 numbers and RFC 5737 addresses.

## 6. A deployment row between two generic rows

A section of `@sip/rfc-delta-rules` holds generic rows G1 then G2. A deployment row D shares
probes with each, and must lose to G1 and win over G2 on them. Only G1, D, G2 gives both
rulings. Placing the section whole puts D ahead of both or after both, and either flips one
of the two rulings. The order rule admits every order that keeps G1 ahead of G2 and refuses G2
ahead of G1; the deployment's own golden file pins where D sits.

## 9. A campaign cell

A pack that places no row of its own names the directory of its lane lists in `pack.toml`
(`[deltas] lists`), and a lane its list (`[differences] delta_list`, ADR-0060 appendix §11). The
lists name generic ids only; a list `<name>.deltas.json` beside the lane's own file stands in.
A list that does not load refuses the run before its job opens.

- A campaign cell names no flows document: its bundle is confronted for its shape and
  retransmission probes alone (`@sip/pipeline` `confrontShapes`). No header probe arises, so
  no header row answers a campaign cell; the lane's `[differences]` table states its header
  differences by class. Its bodies stay the interpreter's to judge.
- The classification explains the verdict's failures; it never judges the cell. A verdict
  failure is stated as the rule that names it where the probes at its place (every probe at
  its step, or the strays of the leg and CSeq of a datagram no step claimed) are one or more,
  each `accepted`. A `known_bug` entry answers nothing there: the failure stands. The
  counting line names the list that decided: its file, and whether it is the pack's.
- A probe its lane does not accept decides nothing, in either direction: a failure it answers
  stands as a failure, and a probe at a step with no failure changes no verdict. Each shows on
  an informative line: its signature, its class and its rule.
- The bless's RFC inheritance and body gate do not run: every gating RFC charge keeps the
  cell red, and a passing cell stays passing.
- A new generic row reaches such a pack at once, unlisted until a list names it.
