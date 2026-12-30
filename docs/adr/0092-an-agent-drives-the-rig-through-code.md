# An agent drives the rig through code

**Status:** proposed (2026-12-30). Extends [ADR-0060](0060-the-rig-is-a-pluggable-base.md).

**Owner:** `ts/session/` (the session process and its functions), `ts/site/` (the `/mcp` route),
`crates/pivot-replay` (the batch process), `crates/pivot-interpreter` (the close on a stop).

Signatures, protocol lines and the files a session writes are in the
[appendix](appendix/0092-an-agent-drives-the-rig-through-code.md).

## Context

The machine that reaches a SIP network is often not the one an AI agent runs on. The agent needs
to write a test, run it, read what went wrong and try again, many times an hour. The site starts
jobs and shows results, but a job costs seconds of set-up for a call of a few hundred
milliseconds, and nothing on the site writes a case.

## Decision

1. **An MCP server on the site.** The site serves `/mcp` (Streamable HTTP) with three tools:
   `run_code`, `stop` and `bash`.
2. **`run_code` runs TypeScript in a session.** The code is the body of an Effect generator:
   `yield*` stands at its top level. Its top-level variables, functions and types stay for the
   next calls of the session, under their types. The code is type-checked first, and nothing runs
   when the check fails. A name may be declared again with another type.
3. **Every call answers one of five cases**: `Rejected` (the type check failed, nothing ran),
   `Failed` (the typed error, or the defect), `Done` (the value), `Running` (an id: the code goes
   on in the session) and `Job` (a job's number and page). A call answers within its wait, 45 s
   by default and 50 s at most: common clients drop an HTTP request at 60 s.
4. **The session is named in the call, not by the connection.** `run_code` takes a `session` id;
   without one it opens a session, and every answer states the id. A lost connection stops
   nothing. Only `stop` does.
5. **Code still running does not hold the session.** Other calls run beside it, and read its
   printed output or wait for it by its id. Its variables appear when it ends. When a later call
   has declared the same name meanwhile, the later value stays, and the value of the call that
   ended is read by its id. Code that fails or is stopped keeps the variables it had set.
6. **A session is a process of its own**, started detached as a job is, reached by the site over
   a unix socket in the session's directory. A restart of the site loses no session: the client
   initialises again and names the same one. A session with no call for 8 hours and nothing
   running closes.
7. **`run` is not a job.** `run(cases, …)` answers its results as objects. It opens no job row and
   appears in no campaign history. It ends with its session. A wait the case does not state is
   bounded by the run's `within`, 10 s by default, so that a missing message costs seconds, and
   the result states the bound. `campaign.start` and `fuzz.start` open jobs, which outlive the
   session and a restart of the site.
8. **A session keeps its lane standing.** The lane's system and its batch process stand at the
   first run and stay for the next ones. They are given back after 4 hours without a run
   (`[mcp] lane_idle` in `rig.toml`), when the session closes, or on `stop`. The stand is sized
   by the lane's concurrency. A run that finds its lane dead, miswired, or left with an open call
   by an earlier run gives a managed system back and stands it again.
9. **A standing lane holds its own lock and not the box.** The session holds the lane's exclusive
   lock while the lane stands, and takes the box's quiet lock for the length of each run only.
   The lock names the session and the processes that the lane stands: whoever breaks the lock of
   a dead session ends them first. A job that wants the lane is refused at once with the
   session's name, and `stop` gives the lane back from any session.
10. **A session does not block itself.** Its runs on one lane queue. A job, or another lane that
    shares an address, gets a lane that the session holds idle: the session gives it back first.
    When a run of the session is on the lane, the start fails and names the run. A run waits for
    a busy box, and its progress names who holds it.
11. **A run is a batch on a borrowed stand.** It goes through the one batch driver (ADR-0060 item
    3): the collectors open before its cells and close after them, and the batch's end gates are
    read after each run, without ending the batch process. They judge the cells of that run
    alone, and never rewrite a result already answered.
12. **A stop ends the calls.** On a stop, the batch process places no new call and stops the
    scripts of the calls in progress. The generic close then ends each one within 10 s, by the
    CANCEL, the answer or the BYE it owes, a called party sending its own BYE. An INVITE that nothing answered cannot be cancelled (RFC 3261 §9.1): it is
    named in the result as left open. A SIGTERM does the same. `stop` takes a running id, a job,
    a lane or a session.
13. **A case may have a check in code.** A case module exports its checks beside its cells, by
    case. A check is a function over the finished call: its legs, its messages and what each
    party heard, never its status. It answers a verification line of its own, on every lane, in a
    session and in a campaign, before a retry is decided. It replaces no other line. A check that
    throws fails its line.
14. **Files are the only way to keep something.** Cases, shapes and lanes are files of the
    workspace, which is a git repository. The agent writes and commits them with `bash`, and
    loads them in the session, which reads a changed file again. `run` says when the standing
    lane differs from its file. A campaign of the workspace (`[campaign.<name>]` in `rig.toml`) runs its case
    files, and `campaign.start` takes one by name or the files themselves.
15. **Fuzzing stays a program.** `fuzz` starts `callfuzz-loadgen` as a job of its own kind on a
    lane and reads its output: the failures by signature, a ladder, a replay of one seed, a
    reduction. A lane states where its system sends the generator's calls, and one that does not
    refuses the job. A replay or a reduction holds the lane as a run does. A failure worth
    keeping is written as a case.
16. **A pack adds to the session.** `[modules] session` in `pack.toml` names one module: its
    functions, its shapes, their help and examples.
17. **The token is a shell.** The server is off until `rig.toml` has an `[mcp]` table. Every
    request then carries a bearer token, kept in a file only its owner reads. Whoever holds it
    runs commands as the site's user, with no sandbox (ADR-0060 item 18). The site stays bound to
    loopback by default, and encryption is the tunnel's or the proxy's.
18. **Little text by default.** A passing case prints one line and a failing one its reasons. The
    ladder, a message, a log is asked for. A call prints 20,000 characters at most and says how
    many it cut; the whole value stays in its variable.

## Considered and rejected

- **A tool per action.** Each result crosses the agent's context, and a loop over results costs a
  call per item.
- **Every long call as a job.** A row and a history for each trial of a case.
- **The MCP Tasks extension for long calls.** The server library does not have it, and
  `Running` works with every client.
- **Holding the HTTP response open.** A client's time limit would cancel the test.
- **A second SIP engine for live calls.** What the agent tried is what a campaign runs.
- **A `save` function.** It would duplicate the file tools.

## Consequences

- A forgotten session takes a lane for up to 4 hours.
- A run in progress is lost when its session's process dies. The batch process ends its calls.
- The batch process gains two input lines, to end calls and to read its gates, and its SIGTERM is
  no longer immediate. The interpreter's close gains the called party's BYE.
