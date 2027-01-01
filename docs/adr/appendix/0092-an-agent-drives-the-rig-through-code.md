# Appendix to ADR-0092

Item numbers are the ADR's.

## 1. The tools

```ts
run_code({ code: string, session?: string, wait?: number /* s, 45, at most 50 */ }): Answer
stop({ target: string, session?: string }): Stopped   // "r12" of `session`, "job:812", "lane:reference", "s-7f3a"
bash({ command: string, session?: string, wait?: number }): Answer   // in the workspace's root
```

`bash` answers as `run_code` does: `Done` with the exit code and the output, or `Running`. It is a call of a
session. The commands that name no session share one, `s-bash`, so that a command costs no new process of
node. `run_code` without a session opens one, and the time that takes is part of its wait. A stop ends the
command with every process below it. One that the command left in the background goes on until its session ends.

The site owns the opening of a session and its calls, so they go on when the request is lost. To find such a call,
an agent names a session that does not exist, `?`: the error lists the sessions that run, each with its last call.

```ts
type Stopped = { session: string; target: string; said: string; names: ReadonlyArray<string>; sessionEnded: boolean }
```

Call ids count from `r1` in each session, so a stop of one names its session. `names` are the variables that
the stopped call had set. The stop waits 20 s at most for what the code cleans up.

## 3. The answers

```ts
type Answer = { session: string; printed: string; cut?: number; notShown?: ReadonlyArray<string> } & (
  | { _tag: "Rejected"; errors: ReadonlyArray<{ line: number; column: number; message: string }> }
  | { _tag: "Failed"; error: { tag: string; message: string; defect: boolean; next?: string }; names: ReadonlyArray<string> }
  | { _tag: "Done"; value: string; names: ReadonlyArray<string> }
  | { _tag: "Running"; id: string; since: string; progress?: string }
  | { _tag: "Job"; id: number; kind: "campaign" | "fuzz"; page: string }
)
```

`Job` is the answer when the code's value is a started job. `next` says what to do about an
expected error. `names` lists the variables the call set. `notShown` lists the texts of `help` and
`examples` that the code asked for, and neither printed nor gave as its value.

The tools answer it as text only, the case first. They give no `structuredContent`: Claude Code shows an agent
that object in place of the text.

A session that gives no answer is an error of the tool (`isError`, its `next` in the text), not one of these:

- `SessionUnknown`: with the sessions that run, each with its last call;
- `SessionEnded`: how it ended, and its last call;
- `SessionBlocked`: its process runs and is silent 8 s after the wait;
- `SessionUnreached`: the connection dropped and its process still runs;
- `SessionOpening`: it is not open 50 s after the request. The code runs once it is.

## 5. Calls that go on

`calls()` lists them. `output(id)` is what one printed so far, `wait(id, seconds)` its value and
its variables once it ends, else that it still runs. Without `seconds` it waits as long as the call that asks
has until its own answer. A call whose value is such a wait, or that is still in one when its answer is due,
answers `Running` with the id and the progress of the call waited for while that one goes on.

A stopped call is `Failed` with its interruption, unless the stop cut short a function that has a result so
far. The wait then gives `Stopped`, that result as its `value`, and the answer of `stop` says so:
``r5 is stopped: `wait("r5")` has its result``. The `next` of the stopped call's own answer says the same. A
stop that cut several such functions gives a list of their results. The function hands its result to the
session as its cleanup ends (`SessionHost.leaves`); the session keeps it only where a stop asked for the end
of that call, so what the code itself gave up earlier is not taken for it. The session knows nothing of a run,
and an answer of `run_code` keeps its five cases.

Code that names a variable of a call still running is
`Rejected`, and the error names that call, also when an earlier call had set the name. Code that declares the name
of a function of the session, a module's too, is `Rejected`.

A session keeps the first and the last 1,000,000 characters of what a call prints, and as much of what a shell
command writes, with a line between them that says how many it left out. A redirection to a file keeps all that a
command writes.

A `let` that a later call assigns has the new value for every function that reads it. A function keeps
the variables it was written with when a later call declares their names again. What a call acquires in
its scope ends with the call. A name imported from a workspace file keeps the type and the value the file gave
it then, whatever becomes of the file. A new import reads the file again.

A script blocked in a synchronous loop answers nothing: `stop` then kills the session's process
after 10 s without an answer, and says that the session's variables are lost. It does the same to a session
that runs and cannot be reached, and to one that is still opening.

## 6. The session's directory

`<sessions root>/mcp/<id>/`, the root being the workspace's session tree, `runs/`: `socket`, `session.json` (pid and its start ticks, workspace, opened,
last call, lanes held, and when and why it closed), `runs/<n>-<lane>/` (the bundles of each `run`), `lanes/` (what
each stand of a lane writes), `log`, and
the record of a detached start (`cmd`, `started`, `pid`, `exit`). A process that died leaves no closing.
Once the session is open, a write of `session.json` that fails is a line of the log, and the call runs.
A new session removes the directories of sessions that ended more than 7 days ago. A socket's
path holds 107 bytes: under a deeper directory the socket is `session-<hash>.socket` in the system's
temporary directory.

When a session closes or is killed, the processes that its code started in its process group get a SIGTERM,
and a SIGKILL 2 s later. A job leads a group of its own and goes on. What a session that died by itself left
running ends the same way, when `stop` names that session or when it opens again under its id.

## 7. The functions

```ts
help(...fns): string;  examples(...topics): string
lanes(): Effect<ReadonlyArray<LaneInfo>>               // clock, target, state, who holds it, this session's last result
load(file): Effect<ReadonlyArray<Case>, CaseBroken>    // a case file of the workspace
run(cases, { lane, times?, concurrency?, within?, audio? }): Effect<RunResult, RunError>
compare(a, b): RunComparison | CaseComparison          // two runs, or two cases
campaign.list(): Effect<ReadonlyArray<CampaignInfo>, JobRefused>   // the pack's, then the workspace's
campaign.start(nameOrFiles, { lanes? }): Effect<StartedJob, JobRefused>
fuzz({ lane, cells?, calls?, cps?, seed?, audio? }): Effect<StartedJob, JobRefused>
job(id): Effect<JobInfo, JobUnread>

interface JobInfo { id: number; kind: string; over: number; planned: number; waitsFor?: string; audio?: boolean; page: string
  state: "queued" | "running" | "done" | "failed" | "stopped" | "died"
  ended(): Effect<JobInfo, JobUnread>;  log(lines?): Effect<string, JobUnread>
  result(): Effect<ReadonlyArray<RunResult>, JobUnread>       // of a campaign, one per lane
  failures(): Effect<ReadonlyArray<FuzzFailure>, JobUnread> } // of a fuzz job, one per signature
interface FuzzFailure { count: number; seed: string; line: string; draw: string  // the first call that failed so
  ladder(): Effect<string, JobUnread>
  replay({ times? }): Effect<FuzzReplay, FuzzError>
  minimise({ times? }): Effect<FuzzCause, FuzzError> }

interface RunResult { passed: number; failed: number; skipped: number; stopped: number
  results: ReadonlyArray<CaseResult>
  lane: string; within: number; notes: ReadonlyArray<string> /* what became of the lane, why nobody talked, why calls waited */
  openBefore?: number /* calls the system held before the first cell, where it tells */ }
interface CaseResult extends CallView {
  case: string; status: "pass" | "failure" | "error" | "skipped" | "stopped"
  failures: ReadonlyArray<{ check: string; expected?: string; seen?: string; rfc?: string }>
  checked: ReadonlyArray<string> /* the lines that were checked, by name */
  leftOpen: ReadonlyArray<string>; bundle: string
}
interface CallView {
  legs: ReadonlyArray<Leg>; messages: ReadonlyArray<Message>
  heard: ReadonlyArray<{ listener: string; speaker: string; from: number; to: number
    file?: string /* that of its listener */; lacks?: string /* what the file lacks of it, or why there is none */ }>
  audio: ReadonlyArray<{ listener: string; file?: string /* WAV of all it received */; lacks: ReadonlyArray<string> }>
  ladder(): string
}
```

`RunError` is `LaneHeld` (by whom, since when), `LaneUnready`, `LaneUnknown` or `CaseBroken`, each with its
`next`. A failing case is a result and never an error. A case that the lane cannot run is `skipped`, with
the reason. So is one that would pass but for a claim that nothing on the lane answers: the reason names
the claim and what would answer it. A stored campaign counts that case as passed, and its result page
shows the claim. A case that claims nothing of its call records is not judged on them. The correlation windows
end with the last call of the run. A run that is stopped answers what it has: its calls ended by the
close of item 12, the cases it did not reach `stopped`. The id of its call gives that result for as long as
the session lasts (§5). `lanes()` has it as `last` until the next run on that lane ends.

Where `audio` is kept, each party has one WAV file, as long as the call and on the clock of `from`, `to`
and the messages. It holds what the party's endpoint received, whoever sent it: the system's own music and a
stream that reached two parties too. The rest is silent, digits too. What the endpoint received and the file does
not hold is in `lacks`, each with its reason: a codec that the rig does not decode, packets past the bound of what
it keeps, too many sources. A party that received nothing else has no file. With `audio: "failing"`, the files of
a case that passes are removed before the result is given.

A reason names the message by its leg (`A final status: expected 404, seen 486`), in the same words on
every lane. The first reason of an `error` is why nothing was judged.

`compare` aligns the messages of each leg in their order. It gives the status on each side, the reasons
and the messages that one side alone has, and all that differs in the other messages: Request-URI, headers,
session description, body. Two results are the same only where all of that is equal. What changes with each
call or each lane is masked by a list that `help(compare)` prints, and nothing else is: a header that the
system of one lane adds is shown. A hold is no address, so it is shown too. A header that
the case's run configuration (`run-config.json` of its bundle) stamps to reach a lane has its value masked,
so a system that relays it differs from one that does not. Between two lanes, what each dial wrote is no
difference of the call: such a header where the rig sent it, a relayed one that the other lane's dial does
not write, and a Request-URI that names no user but the address such a header states, which compares as the
user the case dialled.

A job is read from the store and from the files it wrote, so any session reads any job. A job told to stop
whose process ended before it closed its row is closed as stopped by whoever reads it next. A fuzz job that was
stopped lists no failure: a call cut short tells nothing of the system. A call placed again counts as `failed`
where it fails by the same signature; the other ways its calls failed are apart, in `others`. A reduction says
which form of a case holds what is left: `defineBasicCase`, `CallFlow` for any other call a case can play,
`none` where the failure needs a lossy network, an odd layout of a message or audio. A campaign asks each case for a
claim on its call records, which `run` does not. The campaigns of the workspace's `rig.toml` stand in place of
the pack's of the same name.

What the code of a workspace imports by name is offered: node's own modules, `effect`,
`@sip/basic-case` and each module of `[modules] imports` in `pack.toml`, `<package>/<path>`, resolved from the
pack's directory. A case file loads with the same names in a session, in a campaign and in
`siprig-campaign validate`. A name that is not offered, or a module that the offered package does not have, is
looked for in the workspace: a package of its own, an alias of its `tsconfig.json`. What names nothing is refused
with the names offered. `help()` lists the pack's modules, and `help("<name>")` prints what one declares, with its
doc comments.

A module gives its functions as a `SessionModule` (`ts/session/src/session-module.ts`): an interface in a
TypeScript file, whose doc comments are the help, and an Effect that makes the functions.

## 9. Who holds what

| Who | Holds the lane's lock |
|---|---|
| a session's run, fuzz replay or reduction | from its first call to the end of its last |
| a session's lane that stands idle | never: it is given back to whoever asks |
| a campaign, a replay or a fuzz job | from just before its system stands until it is down |
| any run on a simulated lane, or on one stating `exclusive = false` | never |

The lock is one per address that the lane states. Its file states its system's, its endpoints' and
its routing backend's. A part of it states any other its system listens on, an operator port for
one: every `host:port` a part holds is locked, whatever the field is called, so a part that a pack
adds later has nothing to declare. A part of a kind marked `shared` gives none, for several lanes use
that system at once. A lane that states no address is locked by its name. Two jobs on lanes that share an
address wait for each other, and a wait says for whom. A session's `run` on a lane where another's
calls run fails at once with `LaneHeld`.

The load limit is another lock, for the memory of the box. A replay or a campaign of more than 100
cells takes it: alone on a real clock, with the other large ones on a simulated clock. A session's
runs take only the lane's lock.

A job builds what its lanes run before it takes any lock. A campaign holds the environment it
provisions until its last batch's calls and collectors ended. Where a cell of that batch may still
be replayed again, only its verdict tells, so the batch is judged first. The campaign holds the
environment until the job's collectors closed where one of them may still read it, and to its end
where it has setup operations to heal.

A lane that a session keeps standing is stated in `standing/<session>.<lane>.json`, beside the locks: the
session and its root, the names of the lane's locks, the pids of its batch process and its system with
their start ticks. Whoever takes one of those locks asks the session, on its socket, to give the lane back,
and waits until the processes are gone, 90 s at most. No run is cut short: while one goes on, its session
holds the locks. The session's next run stands the lane again and says who had it. What a dead session
left, on any lane, is ended by whoever next takes a lane or calls `lanes()`: the processes have 15 s to end
by themselves, then get a SIGTERM, and a SIGKILL 15 s later.

A stop of a lane ends all that the session has on it, in one answer: its runs, the calls it places again,
the system it keeps standing.

A collector that writes or drains one thing locks that thing by its name (`locks_on`, ADR-0060
appendix §5), so two lanes with files of their own do not wait for each other. A wait for such a lock
is on the job's row, and a stop ends it.

Runs side by side may slow each other. A run on a real clock names the runs that were beside it, and
the box's CPU pressure where it was high, in its result and on each red cell.

## 11. The batch process's new lines

It reads two:

- `{"hangup":{"specs":[…]}}`: the scripts of the cells named, or of every running cell when `specs`
  is absent, stop where they are, and the generic close ends their calls within 10 s. In this close
  every leg starts its own teardown: a leg that answered sends its BYE once the ACK confirmed its
  dialog (RFC 3261 §15). A caller cancels an INVITE that has a provisional, and waits for one that
  has none (§9.1). A leg whose INVITE arrives after the order claims it and answers 480; one that no
  leg can claim is named as left open. A call that settled and holds only its window ends it now.
  Each cell then writes its `cell` line: exit code 5, its summary `stopped: …` naming by leg what is
  still open. The code alone states the outcome, so the line's shape is the same for every cell, and
  a reader that does not know the code takes it for an error, never a pass or a failure of the
  system. The bundle's verdict fails the steps that never ran as `flow-incomplete`, and a cell told
  after its last step keeps the verdict its flow earned.
- `{"gates":{"ask":n}}`: the end's gates read now, over the cells placed since the last ask,
  answered `{"gates":{"ask":n,…}}` in the form of the `end` line. The caller asks when no cell runs.
  The end's own gates cover only the cells no ask did, and no later ask judges or writes a cell
  again. An ask charges its cells only where the system holds more than the last ask read. The gate
  still fails while the system holds calls from before, and says so.

It writes one more, `{"calls":{"spec":…,"state":"ringing"|"up"|"over"}}`, each time the calls of a running
cell change state as their callers see them: a first provisional above 100 to the initial INVITE, a 2xx to
it, a failure final or a BYE. A repeat and a re-INVITE change nothing. A cell of several calls is up while one
of them is, else ringing while one rings. Every hosted lane has the line, the simulated one none. It is
progress alone: no verdict reads it, a cell may end without an `over`, and a line that does not decode is said
on stderr. A session counts the cells by it: `0 of 3 cases over on reference, 1 ringing, 2 up`, a state that
no call is in left out. A campaign does not listen.

A stop writes `hangup` and reads the cell lines before it interrupts anything, whatever grace the
stop carries. A replay job told to stop places no call after it, and a cell it hung up stays
`planned` on the job, for a resume to replay. The batch's end gates are read where every cell placed
wrote its line and the process lives, so a cell that landed is judged. A cell that the stop cut
before its line leaves them unread. The process's kill grace is 15 s.

SIGTERM, SIGINT or SIGHUP does as `hangup` without `specs`: the process waits 12 s at most for the
cell lines, then exits 143. It reads no end gate and writes no `end` line, since the gates' own
waits are longer than the kill grace. A second signal ends it at once. The death of the process that
started the batch does the same as a SIGTERM. The batch process leads a process group of its own, so
a signal to the harness's group never reaches it, and a kill of that group ends its calls by this
path. The batch watches that process, not its standard input, which a living harness closes with
cells still running to say that no more will come.

## 13. A check in code

```ts
export const checks: Record<string /* case */, (call: CallView) => ReadonlyArray<string>>   // `Checks`
// one line per thing wrong; an empty answer passes
```

Its line is `case-check`, answered in the process that judges the cell, over the cell's bundle: it
fails once for each text, else it passes once. A check that throws or answers no list of strings
fails it with what happened. A cell whose calls were not judged (skipped, or an error of the rig)
has no such line, nor has a case without a check. No lane may leave it out (`[not_checked]`). A
name that is no case of the module refuses the module, as do `checks` that are no plain record. An
on-failure collector sees a cell that its check alone failed. A result names `case-check` in `checked`
where the check ran, and a pass prints it: an `import` of a case file brings its cases without their checks.

Each cell of the case, each of its sub-cases, carries the check as `check`, so a case of a session
may state one with no file. `load` and `campaign.start` type-check a case file of the workspace
and what it imports, its checks included, and refuse it with the place of each error. An `import type`
from a package that the session does not offer is no error: the file runs without it.

## 17. The workspace's settings

```toml
[mcp]
lane_idle = "4h"
session_idle = "8h"
token_file = ".siprig/mcp-token"   # made at the first start, mode 0600, named in the workspace's .gitignore
```

All are optional, a time is a count and one of `s`, `m`, `h` and `d`, and the site reads them when it starts.
Without the table `/mcp` answers 404. `init --mcp` writes a file with the table on, and changes no file that exists.
The container holds the workspace alone, unless `up --repository` mounts the repository that holds it, for the
agent's commits from a subdirectory, a worktree or a submodule. The site opens each session with the option `laneIdle`, which a module
reads in `SessionHost.options`: a string Effect's `Duration` reads, `"14400000 millis"` by default.
