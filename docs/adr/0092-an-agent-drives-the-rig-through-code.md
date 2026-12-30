# An agent drives the rig through code

**Status:** proposed (2026-12-30). Extends [ADR-0060](0060-the-rig-is-a-pluggable-base.md).

**Owner:** `ts/session/` (the session process and its functions), `ts/site/` (the `/mcp` route),
`crates/pivot-replay` (the batch process).

Signatures, protocol lines and the files a session writes are in the
[appendix](appendix/0092-an-agent-drives-the-rig-through-code.md).

## Context

The machine that reaches a SIP network is often not the one an AI agent runs on. The agent needs
to write a test, run it, read what went wrong and try again, many times an hour. The site starts
jobs and shows results, but a job costs seconds of set-up for a call of a few hundred
milliseconds, and nothing on the site writes a case. A tool per action would need dozens of
tools, and every result would pass through the agent's context whole.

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
   ended is read by its id.
6. **A session is a process of its own**, started detached as a job is, reached by the site over
   a unix socket in the session's directory. A restart of the site loses no session. A session
   with no call for 8 hours and nothing running closes.
7. **`run` is not a job.** `run(cases, …)` answers its results as objects, in seconds. It opens no
   job row and appears in no campaign history. It ends with its session. `campaign.start` and
   `fuzz.start` open jobs, which outlive the session and a restart of the site.
8. **A session keeps its lane standing.** The lane's system and its batch process stand at the
   first run and stay for the next ones. They are given back after 4 hours without a run
   (`[mcp] lane_idle` in `rig.toml`), when the session closes, or on `stop`.
9. **A standing lane holds its own lock and not the box.** The session holds the lane's exclusive
   lock while the lane stands. It takes the box's quiet lock for the length of each run only, so
   an idle lane delays no other lane. Another run that wants the lane is told which session holds
   it, and `stop` gives the lane back from any session.
10. **A session does not block its own jobs.** A job started from a session on a lane that the
    session holds idle gets that lane: the session gives it back first. When a run of the session
    is on the lane, the start fails and names the run.
11. **A run is a batch on a borrowed stand.** It goes through the one batch driver (ADR-0060 item
    3): the collectors open before its cells and close after them, and the batch's end gates are
    read after each run, without ending the batch process.
12. **A stop ends the calls.** On a stop, the batch process places no new call and stops the
    scripts of the calls in progress. The interpreter's generic close then ends each one by BYE,
    CANCEL or the answer it owes, within 10 s. A call still open after that is named in the
    result. A SIGTERM does the same. `stop` takes a running id, a job, a lane or a session.
13. **A case may hold a check in code.** `check` is a function over the finished call: its legs,
    its messages and what each party heard. It answers a verification line of its own, on every
    lane, in a session and in a campaign. It is evaluated beside the RFC audit and replaces no
    other line. A check that throws fails its line.
14. **Files are the only way to keep something.** Cases, shapes and lanes are files of the
    workspace, which is a git repository. The agent writes and commits them with `bash`, and
    loads them in the session. A file is read again when it changed, a lane file at the next run
    that finds the lane not standing: `run` says when the standing lane differs from its file.
15. **Fuzzing stays a program.** `fuzz` starts `callfuzz-loadgen` as a job on a lane and reads its
    output: the failures by signature, a ladder, a replay of one seed, a reduction. A failure
    worth keeping is written as a case.
16. **A pack adds to the session.** `[modules] session` in `pack.toml` names one module: its
    functions, its shapes, their help and examples. The base's functions are the same with or
    without a pack.
17. **The token is a shell.** The server is off until `rig.toml` has an `[mcp]` table. Every
    request then carries a bearer token, kept in a file only its owner reads. Whoever holds it
    runs commands as the site's user: there is no sandbox, as for pack code (ADR-0060 item 18).
    The site stays bound to loopback by default, and encryption is the tunnel's or the proxy's.
18. **Little text by default.** A passing case prints one line and a failing one its reasons. The
    ladder, a message or a log is asked for. A call prints 20,000 characters at most and says how
    many it cut; the whole value stays in its variable.

## Considered and rejected

- **A tool per action.** Each result crosses the agent's context, and a loop over results costs a
  call per item.
- **Every long call as a job.** A job row, its set-up and its history for each trial of a case
  being written.
- **The MCP Tasks extension for long calls.** The server library in use does not have it. The
  `Running` case works with every client, and Tasks can carry it later.
- **Holding the HTTP response open.** The protocol makes a closed response a cancellation, and a
  client's time limit would stop the test.
- **A second SIP engine for live calls in the session.** Every call is a declared case, so that
  what the agent tried is what a campaign runs.
- **A `save` function.** It would duplicate the file tools, without review or history.

## Consequences

- An agent that forgets a session leaves a lane taken for up to 4 hours. The refusal names the
  session, and `stop` frees the lane.
- A run in progress is lost when its session's process dies. Its calls are ended by the batch
  process, whose standard input closed.
- The batch process gains two input lines, to end calls and to read its gates, and its SIGTERM is
  no longer immediate.
