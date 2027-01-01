# Delta rules run on a generic engine

A delta rule names one kind of difference between a replay and its capture. It is no exemption. An
exemption (ADR-0001) accepts a non-RFC shape when a message arrives. A delta rule explains a difference
after the run, and a lane's list says what it is worth there.

The engine (`@sip/delta-rules`), the rows any B2BUA replay meets (`@sip/rfc-delta-rules`) and the bless
that reads a finished cell again (`@sip/bless`) are upstream's. A deployment brings its case facts, its
own rows, its sections, its lane lists and the words of its own platform.

- **The first match wins, by section, then by place.** A golden file pins the winner of each pair of
  rules that can name one difference.
- **A generic row is one of three kinds**: a value an RFC leaves to the sending stack or to arrival
  order, a break of a named RFC clause by the captured side, or documented behaviour of this repository's
  B2BUA or rig, which cites its ADR. A third-party stack's habit that breaks no clause is a row only where
  a capture of the reference pack needs it. No generic row names a break by the replayed system.
- **A row moves here as soon as it is generic.**
- **Upstream orders its rows.** A deployment may put its own between them and never reorders them.
- **A campaign cell's shape failures are read by the same rules.** A failure that the lane's list accepts
  becomes a difference the lane states (ADR-0060), and one it does not accept stays a failure.
- **Ids never change.** Lane lists and stored verdicts read them. The one exception is a row that moves
  here with a deployment's word in its id. The deployment renames it everywhere in one commit.

## Rejected

- **A priority number per row, or the generic rows as one block.** A deployment's row wins over one
  generic row and loses to the next.
- **No two generic rows matching one difference.** A captured side's break and a value the stack
  allocates can sit on one header.
- **A row moving here at its second user.** The next deployment writes it again first.
- **The engine inside `@sip/pipeline`.** The pipeline extracts and compares. Rules stand on top of it.
- **The bless inside `@sip/delta-rules`.** It reads a cell's records and never a rule.
- **Header words in the engine.** How a deployment groups headers is its reading of its platform.
