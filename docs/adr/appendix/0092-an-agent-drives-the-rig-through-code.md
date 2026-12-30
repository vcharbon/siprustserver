# Appendix to ADR-0092

Item numbers are the ADR's.

## 1. The tools

```ts
run_code({ code: string, session?: string, wait?: number /* s, 45, at most 50 */ }): Answer
stop({ target: string }): Stopped            // "r12", "job:812", "lane:reference", "s-7f3a"
bash({ command: string, session?: string, wait?: number }): Answer   // in the workspace's root
```

`bash` answers as `run_code` does: `Done` with the exit code and the output, or `Running`.

## 3. The answers

```ts
type Answer = { session: string; printed: string; cut?: number } & (
  | { _tag: "Rejected"; errors: ReadonlyArray<{ line: number; column: number; message: string }> }
  | { _tag: "Failed"; error: { tag: string; message: string; defect: boolean; next?: string }; names: ReadonlyArray<string> }
  | { _tag: "Done"; value: string; names: ReadonlyArray<string> }
  | { _tag: "Running"; id: string; since: string; progress?: string }
  | { _tag: "Job"; id: number; kind: "campaign" | "fuzz"; page: string }
)
```

`Job` is the answer when the code's value is a started job. `next` says what to do about an
expected error. `names` lists the variables the call set.

## 5. Calls that go on

`calls()` lists them. `output(id)` is what one printed so far, `wait(id, { seconds })` its value
once it ends, else that it still runs. Code that names a variable of a call still running is
`Rejected`, and the error names that call.

A script blocked in a synchronous loop answers nothing: `stop` then ends the session's process
after its 10 s, and says that the session's variables are lost.

## 6. The session's directory

`<sessions root>/mcp/<id>/`: `socket`, `session.json` (pid, opened, last call, lanes held),
`runs/<id>/` (the bundles of each `run`) and `log`. A new session removes the directories of
sessions closed for more than 7 days.

## 7. The functions

```ts
help(fn?): string;  examples(topic?): string
lanes(): Effect<ReadonlyArray<LaneInfo>>               // clock, target, who holds it
load(file): Effect<ReadonlyArray<Case>, CaseBroken>    // a case file of the workspace
run(cases, { lane, times?, concurrency?, within?, audio? }): Effect<RunResult, RunError>
campaign.start({ name | sources, lanes?, case? }): Effect<JobRef, JobRefused>
fuzz.start({ lane, seconds, rate?, seed?, only?, loss? }): Effect<JobRef, JobRefused>
fuzz.failures(job): Effect<ReadonlyArray<FuzzFailure>>  // by signature: count, seeds, ladder()
fuzz.replay(job, seed, { times? }): Effect<FuzzReplay>
fuzz.minimise(job, seed): Effect<FuzzCause>
job(id): Effect<JobInfo>                               // state, progress, results, log()

interface RunResult { passed: number; failed: number; results: ReadonlyArray<CaseResult>
  lane: string; within: number; openBefore: number /* calls the system held before the first cell */ }
interface CaseResult extends CallView {
  case: string; status: "pass" | "failure" | "error" | "skipped" | "stopped"
  failures: ReadonlyArray<{ check: string; expected?: string; seen?: string; rfc?: string }>
  leftOpen: ReadonlyArray<string>; bundle: string
}
interface CallView {
  legs: ReadonlyArray<Leg>; messages: ReadonlyArray<Message>
  heard: ReadonlyArray<{ listener: string; speaker: string; from: number; to: number }>
  ladder(): string
}
```

`RunError` is `LaneHeld` (by whom, since when), `LaneUnready` or `LaneUnknown`. A failing case is
a result and never an error. A cell is answered when its call settled: a correlation window that
follows holds its keys and not the result.

## 9. Who holds what

| Holder | The lane's lock | The box's quiet |
|---|---|---|
| a session, its lane standing, no run | yes | no |
| a session's run on a real-clock lane | yes | yes |
| a session's fuzz replay or reduction | yes | yes |
| a campaign or a fuzz job | yes | yes, on a real-clock lane |

A job waits for a lane that another job holds, and is refused at once by one that a session of
another agent holds. A session's `run` on a lane that another holds fails at once with `LaneHeld`.

## 11. The batch process's new input lines

- `{"hangup":{"specs":[…]}}`: the scripts of the cells named, or of every cell when `specs` is
  absent, stop where they are; the generic close ends their calls. Each writes its `cell` line,
  its outcome `stopped`, within 10 s.
- `{"gates":{"ask":n}}`: the end's gates read now, over the cells placed since the last ask, answered `{"gates":{"ask":n,…}}` in the form of
  the `end` line. The caller asks when no cell runs.

A stop writes `hangup` and reads the cell lines before it interrupts anything. The process's kill
grace is 15 s.

SIGTERM, and a standard input closed by the death of its writer while cells run, do as `hangup`
without `specs`; the process then ends.

## 13. A check in code

```ts
export const checks: Record<string /* case */, (call: CallView) => ReadonlyArray<string>>
// one line per thing wrong; an empty answer passes
```

Its line is `case-check`, answered in the process that judges the cell. A name that is no case of
the module refuses the module.

## 17. The workspace's settings

```toml
[mcp]
lane_idle = "4h"
session_idle = "8h"
token_file = ".siprig/mcp-token"   # made at the first start, mode 0600, never committed
```
