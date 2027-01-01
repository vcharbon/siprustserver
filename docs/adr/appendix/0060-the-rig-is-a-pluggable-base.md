# Appendix: The rig is a pluggable base

The decision part: [ADR-0060](../0060-the-rig-is-a-pluggable-base.md). Item numbers are the
ADR's.

## 1. Three levels

| Level | Holds | Builds |
|---|---|---|
| Base | cut engine, replay library and its plain binary, campaign runner, store, site, lane model, lifecycle, minimal case form, image kit, reference pack | this repository's build |
| Pack | comparison and cut rules, backend double, part schemas, collectors, judges, operations, provisioning, case sources, product binaries | one image, from the base image |
| Test bed | lanes, part files, tags, named campaigns, collection levels, its own collectors, judges, operations, part schemas and cases | nothing |

Base names: `rig.toml` (the workspace file), `pack.toml` (a pack's manifest), the `SIPRIG_`
variable prefix, the `siprig` image. A pack names its wrapper command, its image tag, its site
title and its lanes.

## 2. The rig path

```
<pack or workspace>/
  collectors/<name>/collector.toml   + its executables
  judges/<name>/judge.toml           + its executable or module
  operations/<name>/operation.toml   + its executables
  parts/<kind>.schema.json           a JSON Schema
```

An executable runs with its own directory as working directory and these variables:

| Variable | Names |
|---|---|
| `SIPRIG_CONTEXT` | a JSON file it reads (`context.v1`): the scope, its window, the cells (item 6) and those it is to run (§5), the lane (its name, clock, SIP target and backend, as the base reads them) and its parts, its parameters; a collect's, the wall-clock instant its `collect_s` ends (`deadline`) |
| `SIPRIG_OUT` | a directory it writes attachment files into |
| `SIPRIG_STATE` | a directory kept from `open` to `close` of one scope, or from `inject` to `heal`; an `open` or `inject` finds it empty and its context fresh |
| `SIPRIG_STEP` | the step it runs as (`open`, `collect`, `close`, `inject`, `heal`, `probe`, `judge`), so one file may serve several |

It answers on stdout, one JSON object per line, or in `lines.jsonl` under `SIPRIG_OUT`; its
stderr goes to the step's log. Exit status 0 means it did its work. Any other status, or the
manifest's timeout, means it did not, and the base quotes the log's last line. `open` and
`inject` may leave a process running; `close` and `heal` end it.

## 3. The order of a job

```
job     pre-checks, provisioning, setup operations injected in order
        open the job collectors
batch     stand what the lane stands, open the batch collectors
cell        the call          -> the call's verifications, its claims pending, its exports
            cell collectors, immediate or delayed         the lane is not held
batch     drain, collect and close the batch collectors, join, judge
          retries: a failed cell that declares them runs again in a batch of its own
job     collect and close the job collectors, join, judge
        no verification is pending
        report, then heal the setup operations in reverse order
```

- A pre-check is a job-scope or batch-scope collector with `at = "before"` and no `open`,
  `judge` or `[join]`: it runs over no cell, and no judge, of exports included, decides it. A
  `fail` it answers refuses the job or the batch before any call, with its message on the job
  (an event `refused`). A `not checkable` refuses nothing and stays the scope's line, except a
  `required` pre-check's: that one, its failed or timed-out `collect` included, refuses as a
  `fail` does. A batch's pre-checks run before the lane stands anything.
- An `on-demand` job pre-check runs only for a job that asks for it by name, as one guarding
  what only that kind of job does; a `not checkable` of one so asked refuses as a required
  one's does. A level cannot switch off what a job asks for: an asked pre-check runs whatever
  the level sets it, a level setting an `on-demand` pre-check `never` and a lane excluding one
  are refused at load; set `always`, it runs unasked too. No pre-check is `on-failure`. A job
  asking for a pre-check that a lane excludes, the lane having every part it needs, is refused
  before any pre-check runs.
- A `required` pre-check, of either scope, that a managed lane of the job names no part of
  refuses the job before any pre-check runs, as a missing `required` claim does (item 4); on a
  standing lane it reads `not-checked` (§11).
- Provisioning is one phase the pack fills (`pack.toml`, `[provision]`), once per job.
- A retry is decided when the batch's verifications have answered. Job-scope verifications
  apply to the attempt kept for each cell and start no retry.
- On a simulated lane a batch is the cells the lane's driver runs in one pass. Nothing is stood,
  and batch collectors still bracket it.
- A batch does not stand its system under test down before the delayed collectors of its cells
  have answered or reached their deadline: it joins them once its cells were driven, before
  its end gate reads. What they answered fails a cell for its batch's `on-failure` collectors.
  A stopped batch waits for them to the end of the stop's grace, no longer: those still
  running are cut short, closed, and answer `not checkable`. A batch that fails keeps what
  they answered, and a landed cell whose collectors it cut short is answered `not checkable`
  on their lines, never left passed.
- A capture replay's run rows (one per capture and lane) are not a scope. Its job is.

## 4. Claims and exports

A claim is what a case expects of one collector, opaque to the base:

```json
"postconditions": { "claims": { "call-records": { "count": 1 } } }
```

A case source may add claims beside the document. The interpreter settles a call on its flow
and on the system reporting no active call. It never waits for a claim. The claim becomes a
pending verification of the cell, named after the collector, and the cell description carries
it (item 6).

An export is a file `exports/<collector>.jsonl` in the cell's directory, or in the batch's for
what the batch process knows, written through the registration seam (item 13) when the cell or
the batch ends. Its lines are record lines (item 5). A simulated system under test exports the
records it would have published. A backend double exports what it alone saw of a call.

| Case | What answers the claim |
|---|---|
| a collector of that name is wired on the lane | its judge, over its records and the exports |
| no collector wired, exports exist, the path's collector of that name names a judge, or a judge of that name is on the path | that judge, over the exports |
| neither, and the collector is `required` | the batch is refused before any call |
| neither, not `required` | the verification is *not requested* and the job says why |

## 5. The collector manifest

```toml
schema   = "collector.v1"
name     = "call-records"
scope    = "batch"             # job | batch | cell
at       = "after"             # before | after
needs    = ["records-store"]   # lane parts
default  = "always"            # always | on-failure | on-demand
required = false               # true: no level and no lane switches it off
after    = ["sut-log"]         # same scope: collectors whose keys and records it reads
answers  = ["call-records"]    # the verifications it, or its judge, answers
informative = false            # true: none of its lines decides (no judge then)
scope_only = false             # true: it answers its scope's lines alone, never a cell's
judge    = "call-records"      # optional
claimed  = false               # true: runs only where a planned cell claims under its name
locks    = ["records-chain"]   # box-wide, held from open to close; never at cell scope
locks_on = ["cdr-file.file"]   # the same, on what a field of a part it needs holds on the lane
delay_s  = 10                  # cell scope: wall clock, after the cell ended
holds_cell_locks = true        # cell scope: the cell's own locks are kept until it answered

[params]                       # a lane file may override each
poll_s = 1

[join]
key = "call_id"                # omitted: the collector assigns records to cells itself

[timeouts]
open_s = 30
collect_s = 300
close_s = 30

[run]
open    = "./open"             # optional
collect = "./collect"
close   = "./close"            # optional
```

Rules:

- In a job, `open` and `close` run whenever the collector is wired and set `always` or
  `on-failure`.
- `open` reads no cell (`cells` is empty until the scope ended). Where the runner knows the
  cells the scope is to run (an on-demand scope's are those named, a cell scope's its own cell
  alone), every step's context states them as `planned`: `id`, `case`, `sub_case`, `lane` and
  the `claims` the runner knows. A collector that prepares the lab for each cell reads them
  there.
- `on-failure` is read when `collect` would run, after every other collector of the scope
  collected, unless one of them names it in its `after`: the collector runs if a cell of its
  scope failed by then (its own outcome a failure or an error, as the base states it when it
  hands the cells over, or a failed line of its own or of a collector of the scope; every cell
  of a batch whose end did not judge them), and receives only those cells, answering `not
  checkable` on a failed one the base could not describe; where none failed its `collect`
  does not run. Its records join,
  its judge judges and the verifications it promises are filled over those cells alone; where
  it read none, its name is neither joined nor judged. A source that keeps no history is
  collected `always` and cut per cell.
- An `on-demand` collector runs when the site or the CLI asks for it, on the cells named, after
  their job ended: `open`, `collect` and `close` as a scope of its own, one per lane, its
  context's window the span the cells ran in, its directory the ask's own, removed once its
  attachments landed, kept where a step failed so the log its line names stays. What it
  attaches lands on the cell, replacing an attachment of its name. Its lines are said to the
  asker and never merged into the cell: a question asked later does not change a verdict. A
  pre-check, a cell-scope collector, and one the level does not set `on-demand` are refused.
- A failed or timed-out `open` or `collect` answers `not checkable` for every verification the
  manifest names, or for one named after the collector where it names none, on every cell of
  the scope and on the scope, quoting what failed. So does a line of `collect` that is none of
  the table below, names a cell outside the scope or a verification the manifest does not name,
  or attaches no file under `SIPRIG_OUT`. A collector naming a judge answers its lines, and the
  base answers them for it, under the judge's name: the source of the lines a cell awaits.
  Its judge judges none of the cells it failed to collect: an absent record there says nothing
  of the system under test, so those cells end unverified, never failed.
- `close` runs whatever ended the scope, after a failed or interrupted `open` too. A `close`
  that fails is run once more. A second failure marks the job *lab left changed*.
- `locks` are taken per scope: the union of its collectors' locks, once, before its first
  `open`, given back after its last `close`, so collectors of one scope naming one lock share
  it. Where they are refused, each collector naming one runs none of its steps and answers
  `not checkable`. `locks_on` names the lock after the value a part's field holds on the lane, so
  two lanes wait for each other only where they name one file or one queue.
  A lock, or a field of `locks_on`, named by collectors of two scopes is refused at load: the outer
  scope's would hold it while the inner one's waits. So is a lock a cell-scope collector
  names: its scope lasts past the call to its delayed `collect`, over the lane's next cells.
- A collector or judge named like a source the base (`interpreter`, `rfc audit`, `driver`, `rig`) answers lines
  as is refused at load. A collector's line merged into a landed cell replaces only a `pending`
  line of its name and source, never an answered one. A run's index reads its cells with
  those lines merged: a row whose batch has collectors closes once they answered.
- An `informative` collector's lines never decide: the base marks informative each it answers,
  each `not checkable` it answers for it (a failed or timed-out step) and each of its promise it
  fills. One naming a judge is refused at load.
- A `scope_only` collector answers its scope's lines alone: a line of it naming a cell is none
  of its answers, each `not checkable` the base answers for it lands on the scope's line alone,
  and it promises no cell a line. Its failed step never decides a cell. One of cell scope, or
  naming a judge, is refused at load.
- Another source's informative line never stands for a deciding one: a promise of a collector
  whose lines decide is filled on a cell unless a deciding line, or a line of the promise's own
  source (the collector, or its judge), answered its name there. A collector named like a judge
  another collector names is refused at load: its lines would carry that judge's source.
- A `claimed` collector of job or batch scope runs only where a planned cell of its scope
  states a claim under its name. Where the planned cells are stated and none does, it is not
  opened, collected or closed, and answers nothing. Where none are stated (a capture
  replay), it runs. One of cell scope, required, or a pre-check is refused at load.
- Timeouts default to 30 s for `open` and `close`, 300 s for `collect`.
- `after` orders collectors of one scope. A wider scope always runs after a narrower one ended
  and reads its keys and records without declaring it. An `after` naming a collector that is
  not wired on the lane orders nothing. Collectors free to run go by name. A cycle of `after`
  among one scope's collectors is refused at load.
- A job-scope collector that needs a part runs once per distinct part file among the job's
  lanes, over the cells of the lanes naming it.
- A cell's collectors are one scope, in a directory of its own: opened before its call, each
  collecting `delay_s` (the lane's override first) after the call ended, on the lane's clock,
  then closed, while the lane runs its next cells. A line of their `collect` naming no cell is
  the cell's. Each has its own deadline, its `collect_s` from when it was due or, later, from
  when the one collecting before it answered: past it, it answers `not checkable` on the cell
  and the next one collects, what came in before kept. Their judges, run after, are each
  bounded by their `judge_s`.
- `holds_cell_locks` keeps the cell's named locks (two cells holding one never run at once),
  and the lane of a cell that runs alone, past its call's end, until its collectors answered
  or reached their deadlines and closed; its slot on the lane is free at the call's end.
- No cell-scope collector runs on a simulated lane (item 12). A batch there says so of each one
  wired, an event `not-run` naming the collector and the lane, which refuses nothing.

The lines of `collect`:

| Line | Meaning |
|---|---|
| `{"record": {…}, "key": "<value>"}` | a record the base joins by the manifest's key |
| `{"record": {…}, "cell": "<id>"}` | a record the collector assigned itself |
| `{"verification": "<name>", "cell": "<id>", "answer": "pass\|fail\|not-checkable", "message": "…", "detail": {…}}` | an answer; without `cell` it is the scope's own |
| `{"key": "<name>", "cell": "<id>", "values": ["…"]}` | a key added to a cell |
| `{"attachment": {"kind": "log", "title": "…", "file": "<path under SIPRIG_OUT>"}, "cell": "<id>"}` | an attachment; without `cell` it is the scope's own; `name` defaults to the instance's (the collector's name, `-<lane>` added per part set) |

The base copies an attached file under its holder's `collected/<instance>/` and lists it in the
holder's `attachments.jsonl` (§9). The TypeScript helper `defineCollector`
(`@sip/rig/define-collector`) hides the files and the lines: one module serves every step,
`SIPRIG_STEP` choosing. A collector in another language needs no library.

## 6. The join, the cell description and the judge

The base indexes the scope's cells by their values of the manifest's key once, then reads the
records of a name in one pass, looking each up. The records of a name are those its instances
returned and those the scope's exports hold. They are joined once the name's last instance
collected, so a later collector reads them.

- A record matching one cell is joined to it: a line of `joined/<name>.jsonl` in the cell's
  directory, the file `records` names. A record a collector assigned names its cell by id.
- A record matching no cell is *unclaimed*. A record matching several is *ambiguous*. Both are
  joined to no cell and kept on the scope: the attachments `<name>-unclaimed` and
  `<name>-ambiguous` (kind `log`, `joined/<name>.unclaimed.jsonl` and `.ambiguous.jsonl` in its
  directory, each line as its writer stated it, an ambiguous one with the `cells` it matched).
- An export names a cell by its directory's name: the process that writes it does not know the
  id its scope reads the cell by (a retry's, a repeat's). The base reads the name as the scope's
  cell whose directory bears it, in a cell's own export that cell alone.
- The keys exports and collectors add are kept in the cell's `keys.json`. A wider scope
  describes the cell anew off its directory and reads them, and its joined records, there; a
  `keys.json` or `joined/` there that cannot be read leaves the cell undescribed, as does a
  `pivot.json` whose postconditions (the cell's stated claims) cannot be read.
- A cell with no record reaches the judge with an empty list.
- A verification nobody answered for a cell, the cell's own lines counted, is `not checkable`
  where it is promised: those a manifest's `answers` names, a collector's own name where it
  names a judge and no `answers`, a judge of exports alone what it answers, on a cell the base could
  not describe too. A collector naming neither may answer its own name and promises none.
- An export line that is none, a key naming no one cell, a line other than a record or a key, an
  export file or directory that cannot be read: each is skipped and said, the rest read.
- Where the scope's input was not handed whole (an export skipped in part, a cell the base could
  not describe, keys or records the base could not write), every `pass` its collectors and
  judges answered is `not checkable` on the cell it concerns (every cell where it is the
  scope's) and on the scope; a `fail` or other answer is kept, a `not checkable` beside it. The
  base answers its own line `input` (source `rig`) `not checkable` on each of them, whether or
  not an entry answered there: the cell never passes, whatever a wider scope answers of it.
- A collect or a judge's run that dies in the base's own reading answers `not checkable` on
  every cell and the scope, saying it died; the scope's other answers stand.
- Exports judged with no collector of their name (item 4) are a batch's. The path's collector
  of that name, wired or not, states how: its judge answers what it answers, the records
  joined on its `[join] key`. With no such collector, or one naming no judge, the judge of
  their name answers that name, joined on `call_id` where no collector states a key.

Every collector and judge reads the cells of its scope in `cell.v1`:

| Field | Content |
|---|---|
| `id`, `case`, `sub_case`, `lane`, `batch`, `attempt` | identity |
| `clock` | `real` or `simulated` |
| `keys` | name to list of values. Always: `call_id` (every Call-ID the test side sent or received), `caller`, `callee`, `request_uri_user` (the users `sip-message` reads off each leg's first INVITE, stated in the recording line's `identities`). Plus the keys the case declares, and those the registration seam and earlier collectors added |
| `legs` | per leg: role, Call-ID, From, To, request-URI, and its start, answer and end instants |
| `timeline` | start and end of the cell, each on the lane's clock and on the wall clock |
| `claims` | per collector name, what the case expects |
| `records` | per collector name, the file of the records joined to the cell so far |
| `verifications` | the lines answered so far: name, source, answer, message, detail |
| `dir` | the cell's directory: its bundle, its exports, its attachments |
| `tags`, `needs` | as the case states them |

```toml
schema = "judge.v1"
name   = "call-records"
module = "./judge.ts"          # or: run = "./judge"
[timeouts]
judge_s = 120
```

A judge is called once per scope with every cell, the unclaimed and the ambiguous records: its
`context.v1` states `judging` (the name, the two files). A module's default export is called
with `{context, out}` and returns its lines as objects (an iterable, a Promise or an Effect of
one); an executable runs with `SIPRIG_STEP` = `judge` and answers on stdout and in
`SIPRIG_OUT/lines.jsonl`. It answers `verification` and `attachment` lines, for the
verifications its collector names (its own name with no collector). A judge that fails (a
module that throws, rejects, dies or returns no iterable included), times out or answers
another line answers `not checkable` on every cell and the scope. Only an executable judge's
timeout is enforced whatever it does: a module judge is trusted code in the base's process
(item 18), timed out only while it awaits, and one that blocks synchronously blocks the base.

## 7. The operation manifest

```toml
schema = "operation.v1"
name   = "restart-worker"
needs  = ["orchestrator"]
locks  = []
stops  = "system"              # optional: its inject names the process it stopped
[params]
grace_s = 5
[timeouts]                     # defaults: 60, 120, 60, 1
inject_s = 60
heal_s = 120
probe_s = 10                   # the whole probe, its "not yet" answers included
probe_interval_s = 1
[run]
inject = "./inject"
heal   = "./heal"
probe  = "./probe"             # optional
```

- `heal` always runs and is idempotent: after a failed or interrupted `inject` too. `probe`
  proves recovery after `heal`: exit 0 is recovered, 75 is not yet (called again every
  `probe_interval_s` within `probe_s`), anything else is failed. A step concludes only from a
  positive answer. These are the rules of ADR-0049 §2; the file format and the variables are
  not its.
- Each executable runs in a process group of its own. A timeout kills the group; a signal to
  the runner reaches only the runner, which then heals.
- A named campaign's `setup` list injects after provisioning and heals in reverse at the end of
  the job, whatever happened, an interrupted job and a SIGINT, SIGTERM or SIGHUP to the runner
  included; the runner's output to a terminal or pipe that is gone never stops a heal.
  A setup name is an operation of the path. One that needs parts runs once per distinct set of
  those part files among the job's lanes, with the first lane naming the set as its context.
  One that needs no part runs once. A name the path lacks, or parts no lane names, refuse the
  job before it opens.
- A case step injects at a named point of its call and heals when the cell ends. The case
  carries a tag that runs alone. The step is an `inject` node of the cell's document whose
  action is `operation:<name>` and whose `after` names the point (`@sip/rig` `OperationStep`);
  the call's next send waits on it. A document injecting any other action, or a step naming no
  point, is refused when its source loads; a case asking for a step and carrying no tag the
  workspace's `rig.toml` declares `alone` is refused at compile.
- The interpreter hands a due `inject` node to the lane's injector and holds what waits on it
  until the answer. The batch process asks it of the rig on its lines: it writes
  `{"inject":{"ask","spec","node","action"}}` (plus `target` where the node states one; `ask` its
  own id of that ask) and resumes on `{"injected":{"ask","spec","node"}}` or
  `{"refused":{"ask","spec","node","reason"}}` on stdin, echoing the three: an answer echoing
  another ask's id resolves nothing. A refusal, stdin closing first, or no answer within 90 s
  fails the cell's run (`inject-refused`, `inject-timed-out`), and its close ends the call, from
  each leg where stdin closed. The rig refuses an inject line that does not decode where it names
  its ask, spec and node, and fails that cell as an environment failure once it ended.
- The base answers an inject by running the operation's `inject` with the cell's context
  (`scope = "cell"`, the cell its one `planned`), `injected` once it exited 0, `refused` with its
  words otherwise; a cell run with no step refuses every inject. Once the cell ended, each step
  whose inject started heals, a failed inject's too; its events are the job's
  (`campaign-runner` `cell-steps.ts`). A heal left changed is the batch's dirty end.
- On a managed lane the base is the system's orchestrator: where a step's inject stopped the
  system, the base stands it again before answering `injected` (a failure to is the inject's
  `failed`), and each heal attempt stands it again where it is still down, between `heal` and
  `probe`. An operation whose manifest states `stops = "system"` names the process its inject
  stopped in `SIPRIG_OUT/stopped`; that death alone is the step's. Any other death the base finds
  stays the batch's system's death (its dirty end) and is the step's event `system-died`, with
  the exit (`lab-host` `replay-sut.ts` `restand`).
- A lane file's `[operations]` table binds the name a case asks for to an operation of the path:
  `name = "<operation>"`, or `[operations.<name>]` with `operation` and `params`, the lane's
  parameters over the manifest's when a case's step runs it. A lane where the name resolves to
  nothing, that lacks a part the operation needs, or that binds a parameter the manifest's
  `[params]` does not declare or of another type, cannot load.
- A heal attempt is `heal` and its `probe`. A failed attempt is run once more. A second failure
  marks the job *lab left changed*, which closes it failed however it ended. One operation's
  failed heal never stops the heals after it. A case step's heal left changed runs no later cell
  of its batch: each is an environment error, not run.
- Each phase is an event of the job with its instant on both clocks (the store's
  `job_events`): `inject`, `injected`, `heal`, `healed`, `recovered`, `failed`,
  `system-died` and `lab-left-changed`, the job's mark.
- A cell whose case asks for an operation its lane binds none of is `not runnable` there.
- A case's own heal time (the wait a lane holds after a disruptive case) is another thing and
  keeps its name.

## 8. Verifications and the final status

A line: `name`, `source` (the interpreter, the RFC audit, the backend double, the in-process
seam, a collector or a judge), `answer`, `message`, and an optional `detail` the site renders
when present: `step`, `expected`, `seen`, `side`. Three marks: `informative` (it never decides
the cell), `waived` (a failure the lane file lists as a known bug) and `stated` (a failure that
is a difference the lane's `[differences]` states its system has, §11; its detail names the
difference and its reason). An expected failure a case declares is a `pass` of the line that
expected it.

An answer `not-checked` is a check the cell's lane states it does not make (its `[not_checked]`,
§11): the line's message is the lane's reason, whatever its source answered, and the base adds
the line, source `lane`, where no source wrote it, in each scope the check's lines stand in (a
cell, and a batch or a job where a collector of that scope answers it, a pre-check and a
scope-only collector on their scope alone), so the details list every check left out. A job
line is `not-checked` where every lane of its collector's instance states it. It never decides
the cell nor refuses a scope: a cell whose other lines pass is `pass`, JUnit passed. A
collector or judge whose every line the lane does not check is not planned there, a `required`
one included, and a claim of it is answered by that line, never *not requested*. Only the
declaration does this: a source the lane names that cannot be read stays `not checkable`.

A cell that ran:

| Its lines, informative, waived, stated and not-checked ones aside | Final status | JUnit |
|---|---|---|
| all `pass`, a `stated` failure beside them | `pass, with stated differences` | passed |
| all `pass` | `pass` | passed |
| one `fail`, none pending | `fail` | failure, typed by `side` |
| one `fail`, some pending | `fail, still verifying` | (job still open) |
| no `fail`, some pending | `ok so far` | (job still open) |
| no `fail`, none pending, one `not checkable` | `unverified` | error |

The campaign's judge marks a verdict failure `stated` where the lane's `[differences]` states
it; the stated ones are lines of the cell whatever its status, and an informative `differences`
line counts them (how many, on how many headers, per difference with its reason). A cell
passes with stated differences only where each of its verdict failures is stated, its
`rfc.json` reads and no finding of it gates, its lane answered a `call` line
(`verifications.json`), and each failing line its lane answered is charged with stated
failures alone; else it fails, its stated lines beside its failures, a missing or unreadable
audit failing it as it does where the lane states nothing. A deciding line charged with stated
failures alone stays on the pass, passing, its stated lines beside it.

Where the pack names the lists of the ready delta classifier and the lane one of them
(`delta_list`, §11), a failure its table leaves is classified (ADR-0062 item 9, appendix §9):
one whose probes at its place the lane's list all accepts is stated as the rule that names
them, the rule's `why` its reason, and the `differences` line names the list that decided. A
probe the list does not accept decides nothing: it shows on the informative line `deltas`,
and the failure it answers stands. The report counts each stated difference, a class or a
rule, by the cells showing it.

A cell that did not run keeps the outcome it has today, with its reason: `excluded` (a tag, or
a shape of case its lane leaves out),
`not runnable` (a need or an operation the lane lacks), `not ported`, each a JUnit skip, and
`error` (the cell could not be driven), a JUnit error. A verification the job's collection
level or the lane did not ask for is *not requested*: no line, and no effect on the status.

## 9. Attachment kinds

| Kind | File | Rendering |
|---|---|---|
| `log` | text or JSON lines | a filterable log |
| `records` | JSON lines of flat objects | one table per record |
| `diff` | expected and actual, per field | a two-column delta |
| `table` | rows with a header | a table |
| `json` | one document | a tree |
| `file` | anything | a download |
| `link` | a URL | a link |

The site compares the `records` attachments of one name between two cells with the `diff`
component, record by position. A `diff` row may carry a `class`, the writer's word for how the
difference reads; the rows of the classes its `quiet` names are listed on demand. A job's text
export includes its `log` attachments.

A writer lists what it attaches in its holder's directory, one JSON line each in
`attachments.jsonl` (`@sip/contracts` `Attachment`): `name`, `kind`, `title`, `file`, `source`.
The last line naming an attachment states it. The store holds one row per name per holder.

## 10. Wiring

```toml
# rig.toml
[collection]
default = "standard"
[collection.quick]
never = ["capture"]
[collection.paranoid]
always = ["capture", "sut-log"]

# a lane file
[collectors]
exclude = ["capture"]
[collectors.call-records]
delay_s = 40
poll_s = 2
```

A level sets a collector to `always`, `on-failure`, `on-demand` or `never`; one it does not
name keeps its manifest's `default`. A job takes the level its `--collection` names, else the
file's `default`, else `standard` (every collector's own default). A level or a lane that names
a `required` collector, or a name the path does not define, a level setting a pre-check
`on-failure`, a level setting an `on-demand` pre-check `never` or a lane excluding one, and a
`--collection` naming no level of the file, refuse the job before it opens.

## 11. The lane file

A lane says where the system is, where the callers are and where the called parties are. The
shortest one:

```toml
system = "192.0.2.10:5060"     # or { caller_side = "…", called_side = "…" }
caller = "192.0.2.20"          # the callers' host; the system's own where it is on loopback
called = "192.0.2.21:5060"     # a list: the n-th called party at the n-th; a host alone: any port
# managed = true               # the rig starts and stops the system; false where absent
```

A party whose SIP goes over TCP or TLS is a table in place of the string, `at` its address and
port. A customer over TLS that the system never connects to, calling a core on UDP:

```toml
system = { caller_side = "192.0.2.10:5061", called_side = "192.0.2.10:5060" }
called = "192.0.2.21:5060"

[caller]
at = "192.0.2.20:5061"
transport = "tls"                  # udp where absent, tcp or tls
listens = false                    # the system never connects to it; true where absent
certificates = "../certificates"   # ca.pem, customer.pem and customer.key, from the lane file's directory
name = "customer"                  # the name its own certificate is for
system_name = "sbc.example"        # the name the system's certificate is for

[correlation]                      # its calls share one connection: what tells them apart
strategy = "to-user"

[fuzz]                             # its parties are the lane's
match = "to-user"
```

The calls of the core to the customer are a second file, its ends swapped: `caller =
"192.0.2.21"`, the table under `[called]`.

The first form stands for the `[sip]` and `[target]` below, with media through the system judged by audio,
and four calls at once, or one at a time where `called` fixes a port and no `[correlation]`
tells the calls apart there. A key a lane on the real clock leaves unsaid takes the default `@sip/rig`
`lane-defaults.ts` gives it, in either form; a stated one is never overridden. A file the base
cannot read holds its own lane out, and no other.

The rig stops a lane only where no call could be placed or judged: a file that does not read, a
bind that is refused. What merely looks wrong is a warning and the calls are placed: nothing
bound at an address of this host the system is stated at (said with `[sip] up`), or nothing that
takes a connection there for a party over TCP or TLS; both sides of its system at one IP address where a
party over TCP or TLS listens and the source of its requests is checked; a party over TCP that does not listen; SRTP on an end
whose SIP is not over TLS, its keys readable on the way; a party's certificate past its dates or not
signed by its `ca.pem`; SRTP on a lane whose system carries no media; drawn calls that lose messages, which a connection does not; a loopback that
tears a 4096-byte datagram. The first run of a session on a stand states them in its result. A lane whose connections do not open within 30 s runs nothing and says
these with why. A check of a standing lane whose collector needs a part the lane does
not name reads `not-checked`, with that reason.

SRTP is stated beside the transport, each end on its own (RFC 4568):

- The end offers or answers `RTP/SAVP` (`RTP/SAVPF` for an AVPF stream) with keys of its own. A description that repeats the one in force states its key again, and another draws a new one; no key that served comes back once another took its place, unless the request that changed it is refused. The keys are test
  keys: the message record shows them, and no other output does. Every judge and recording reads the media unprotected.
- Each early dialog of an INVITE has keys and addresses of its own. In one, an exchange after the INVITE's answer stands: the 2xx changes nothing of it, and the party's own states the key in force (RFC 3261 §13.2.1, RFC 3311 §5.1). A party of RTP sends by the same rule.
- A party refuses, at port 0, an offer its end does not state: SRTP to an end of RTP, RTP to an end of SRTP. It then sends nothing.
- It holds the system to keys of its own, to a new one when it moves, and to no packet in clear: RTP or RTCP, one fails the cell.
- What a party withholds on a stream it refused is not owed only where its case's own stored description states port 0; any other refusal fails the cell.

Its limits:

- Only the first audio stream of a description is keyed.
- Packets in clear are told from ones under a wrong key by their length alone (whole 10 ms of G.711, one event, or of G.729 the packet time of the leg's own player: at another, one in clear counts as unauthenticated). Neither is heard.
- The system's former key is taken for 500 ms after a change in its dialog, an early answer to a re-INVITE included, a provisional figure. That of another early dialog serves until the INVITE's final answer, and 500 ms more.
- Once a dialog settled a later offer, a 2xx that answers the INVITE otherwise than an unreliable 18x did is taken for a repeat, and neither the keys nor the audio follow it.
- Callees that answer under one To tag are one dialog, and its keys those of the last one.
- A second callee's 183 that comes after the first one's 2xx takes over the keys and the audio.
- An offer the party makes before the 2xx is keyed for the early dialog that last settled an exchange.
- A hold at the unspecified address is no move of the system's: its key may stay.
- A party that answers early and again from another port states another key in the 200: a system that holds to the first answer (RFC 3261 §13.2.1) does not hear it.
- A replay is not charged to the system while another leg's path duplicates packets, up to as many as it did.
- A drawn call that does not talk states `RTP/AVP`; where the system carries no media, descriptions ride as stored.
- What a stranger sends in clear to a party under SRTP is not heard and fails nothing, a system that forwards it included.
- No drawn numbering leaps under SRTP unless `rates` states `leap`: a receiver reads no leap of half the sequence space or more (RFC 3711 §3.3.1).

Every key:

```toml
schema = "lane.v1"
clock  = "real"                # real | simulated
order  = 10
[sip]                          # a real lane only
lifecycle = "standing"         # managed | standing
exclusive = true               # whether one run at a time may drive its addresses; true where absent
up = "…"                       # how the system is brought up, said when nothing is bound at it
[[target.chain]]               # the target's elements in order, the caller's side first
name = "b2bua"
caller_side = "192.0.2.10:5060"  # where it takes SIP from each side: a real lane only
called_side = "192.0.2.10:5060"
media = false                  # whether a call's media crosses it
call_id = "replaced"           # kept | replaced: how a call's legs either side are joined
[target.caller]                # a real lane only: the caller endpoints, each at a port the OS places
host = "192.0.2.1"
# addresses = ["192.0.2.1:5061"] #   over tcp or tls, in place of host: the n-th caller endpoint at the n-th
# transport = "tls"            # of either end: udp where absent, tcp or tls
# listens = false              #   over tcp or tls: the system never connects to it; true where absent
# certificates = "../certificates" #   over tls, this and the two below: the directory of ca.pem, <name>.pem and <name>.key
# name = "customer"            #   the name its own certificate is for
# system_name = "sbc.example"  #   the name the system's certificate is for
# srtp = true                  # of either end: its media is SRTP, its keys in its descriptions; RTP where absent or false
# srtp = ["AEAD_AES_128_GCM"]  #   its suites in order, of AEAD_AES_256_GCM, AEAD_AES_128_GCM, AES_CM_128_HMAC_SHA1_80; true: all, in that order
[target.called]                # a real lane only: one of
host = "192.0.2.1"             #   each called endpoint at a port the OS places
# addresses = ["192.0.2.2:5062"] #   the n-th called endpoint of a case at the n-th, fixed
[correlation]                  # fixed called addresses only: the cells run side by side there
strategy = "ruri-user"         # header | to-user | from-user | ruri-user | call-id
# name = "X-Case"              #   strategy header: the header; template = "…${token}…" shapes its value
# extract = "^\\d+-(.+)$"      #   the key, the first capture group over what the called side receives
window_ms = 32000              # how long a cell keeps its keys past its last step, at most 64·T1
[backend]                      # a real lane only
mode = "served"                # served | proxied | none
listen = "192.0.2.1:8080"      # stated unless mode = "none"
holder = "…"                   # what may hold listen, named when it is taken
[backend.http_budget]
new_call_ms = 2000
follow_up_ms = 2000
transit_ms = 1
[pacing]                       # what a replay takes where nobody states it
concurrency = 100
batch_size = 4000
starts_per_second = 10
[pacing.ceilings]              # the most the lane takes
cells = 600
starts_per_second = 50
[pacing.campaign]
concurrency = 50
starts_per_second = 10
timing_tolerance_ms = 20
[timers]                       # the system's own timers a case may name, in ms
keepalive_ms = 30000
known_bugs = ["…"]             # failures this lane waives
[differences]                  # what its system is stated to do otherwise than the reference
judged_headers = ["From", "To", "Call-ID", "CSeq", "Supported"]   # any other one is stated
unjudged = "a header the system does not process"
[[differences.classes]]        # unjudged headers of their own class and reason
name = "stack-advertisement"
headers = ["Accept"]
reason = "…"
[[differences.named]]          # a design difference on a judged header
name = "own-option-tag"
header = "Supported"
adds = ["replaces"]            # the tokens the system adds to the list the reference carries
reason = "…"
[[differences.leaves_out]]     # a shape of case the lane does not replay
shape = "invite-resent-after-challenge"
reason = "…"
# delta_list = "lab-a"          # in [differences]: the lane list (ADR-0062) its cells' failures are classified by
[media]                        # a hosted lane whose target carries media: how its media is judged
judged_by = "packets"          # packets | audio
# playout_depth_ms = 120        # under audio alone: the listener's playout buffer
[fuzz]                         # real clock: where its system sends the calls the generator draws; absent, it runs none
called = "127.0.0.1:5171"      # where the generator binds the called party, by IP address; absent, the called end's first address,
                               # and the caller at the caller end
# caller = "127.0.0.2:5171"    # where it binds the caller; absent, the port before `called`
# transfer = "127.0.0.3:5171"  # where it binds the transfer target; absent, the port after `called`
match = "to-user"              # what tells its calls apart there: to-user | header | call-id
# header = "X-Correlation"      # with header: the one the system copies to the called side
# extract = "^[^-]+-(.*)$"      # with call-id: the pattern whose first group is the caller's Call-ID
# black_box = true             # a system that is not the reference one: only calls no compliant system may fail
# audio = true                 # the audio of its calls is checked, in a run that does not ask otherwise
# cells = "end!=keepalive-unanswered"   # the calls its system can pass, as `--fuzz-cells` states them; a run's own `=` on a dimension holds over it
# rates = ["refer=0"]          # the share of the calls a part of the draw takes, as `--fuzz-rate` states it
# generator = "places-calls"   # simulated clock: the program that hosts the system and places the calls, on the PATH
                               # or an absolute path; beside it black_box, cells and rates alone
[not_checked]                  # the checks this lane does not make, each with its reason
call-records = "this lab keeps no call record"
# site_refusal = "…"            # top level: why the site starts no replay on this lane (a capture's,
                               # a triage row's), its cells needing what only the pack's verbs prepare
[parts]
records-store = "lab-a"        # targets/records-store/lab-a.toml
[tags]
exclude = ["disruptive"]
[collectors]
[operations]
restart-worker = "restart-worker-compose"
```

The target is an ordered chain of elements, the rig's endpoints at its two ends. A real lane's
element states an address per side. A simulated lane's element runs in process: it states
none, its endpoints binding at their document's addresses, or it lays out each cell's simulated
fabric with every address a real lane states, held to the same rules but one: each cell runs on
a fabric of its own, so fixed called addresses hold no cell back, and a `[correlation]` is
read and unused there. The replay places an endpoint stated at port 0 on its fabric. A simulated lane
stating no `[target]` is one element in process that carries no media. A declared simulated
lane whose target carries media plays a media cell in shape mode on its fabric, under the paused
clock: the endpoints bind on the media plane its system offers (`SimulatedRun::media`, the
harness of its fabric), and the cell's media is judged, kept and its `[media]` table read as on a
hosted lane; a system offering none refuses such a cell. The
called endpoints of a case are those a call dials before they place any, in the order
dialled; every other endpoint is at the caller end. Fixed called addresses let a target whose
configuration names its peers be given them before it starts; a lane stating them runs one
cell at a time (`[pacing.campaign] concurrency` over 1 refused) unless it states a
`[correlation]` (below). A fixed address naming port 0, the unspecified host or
a side of one of the chain's elements is refused at load, as is any socket address of the file
whose port is over 65535. On such a lane a case dialling more endpoints than it fixes addresses
is not runnable, and so is a case dialling an endpoint that placed a call before, which binds at
the caller end: over UDP it is at a port the OS places, which the system does not know. One over TCP or
TLS is dialled on its connection. A target carries media where one of its elements does. The runner runs a chain
of one element: a lane whose chain has several is read, and its run refused as not built, since
joining a call's legs across several elements needs a correlation today's calls do not carry.
An element whose `called_side` differs from its `caller_side` is two-sided: it takes SIP from
each side at an address of its own. The lane block of its cells states `called_side` beside
`ingress` (a lane of one address states none, its block unchanged); each called party's requests
go to the called side, the caller end's to the ingress, and each request the system sends a party
and the run records, whichever leg, policy or none takes it, must come from that party's side,
address and port, or the cell fails at `per-side source`: a system sending from its side's IP on
another source port fails it. A connection the system opens comes from a port of its own choosing, so on
one its IP is judged alone: two sides at one IP are not told apart there. A system that routes each call itself (below) is not held to it. A datagram the run never took (one arriving after its settle
window) is not judged. On such a lane a case dialling
an endpoint that placed a call over UDP before is not runnable. The base's hosted lane hands its B2BUA
runner the caller side alone (`B2BUA_LISTEN`), so a two-sided runner binds its called side from
its own configuration. A two-sided element is refused on an unspecified side and with a
`sip-capture` part (a capture of one socket).

A lane stating a `[correlation]` runs its cells side by side on its fixed called addresses.

- **What it gets.** The table is read on fixed called addresses alone, and a part its
  strategy does not read is refused naming the field. The strategies are the load generator's
  (`sip-mux`): `header` reads the header `name` (its value shaped by `template` around
  `${token}`, the key the first capture group of `extract` where stated), `to-user`,
  `from-user` and `ruri-user` the user the called side receives (`extract` optional but for
  `to-user`), `call-id` the first capture group of `extract` over the Call-ID it receives. The
  batch-spec carries the table with the addresses; the batch stands one multiplexer over them on
  its runtime, and each cell binds its called parties there under its keys: under `header` its
  nonce, which each dial carries in the header; under `ruri-user` and `to-user` every number its
  calls dial; under `from-user` its callers'; under `call-id` each call's Call-ID. The
  multiplexer picks the cell, the interpreter's claim the leg within it. The pacing's
  one-cell-at-a-time rule is lifted; a lane stating no table binds and runs as before, its
  batch-spec, lines and bundles unchanged.
- **Callers apart.** A cell's callers bind ports of their own, each call's Call-ID its own,
  so only the called parties need the multiplexer, and those over TCP or TLS (below). Nothing is lost for a system that calls a
  caller back: it reaches the caller's own socket. Behind a system that keeps the Call-ID, the
  caller's leg and the called party's carry one Call-ID on two sockets, and each takes what
  reaches its own: the called party's INVITE opens a leg by its claim there, never the caller's
  dialog (`pivot-replay` `correlated::call_id_kept`). An endpoint at a fixed address both places
  calls and is dialled there; behind a system that keeps the Call-ID, a call whose two ends are at
  one address fails.
- **Parties over TCP or TLS.** Each keeps one connection to the side of the system that faces it,
  open before the first cell of each run (a run waits 30 s for it, then its cells fail as the
  environment's), opened again when it is lost, at the latest a second after the system is back, and shared by its calls, so such a
  lane states fixed called addresses and a `[correlation]`. An attempt of the system to connect
  to one that does not listen is refused and counted, and the calls go on: refused is accepted
  then closed with nothing read, as its address is its own connection's. Over plain TCP a system
  has only the party's address to send it a request at, so it opens a connection of its own there:
  `listens = false` is for a party its certificate names. The batch's end, the result of a session's
  run and the log of a fuzz job state each connection lost and which side ended it, each not open as they
  end, the attempts refused, those not secured with why, those not secured in time, which are laid to
  neither side, and, as siprig's own limits, the connections of the system it closed and its attempts to
  take one with no descriptor left.
  A cell fails as the environment's where the system saw nothing of it: its first message had no
  connection to go on and nothing came from the system. Any other is judged as if there had been no
  outage. Whatever its verdict, its line and its bundle tell each outage it had an instant of, from when
  to when, who ended the connection, and that a failure may come from it; its bundle says first which
  of its parties did not listen or was not connected as it began.
  The RFC audit reads a system over TCP at the address the party connects to, whatever port the system's
  own connection comes from. One that takes SIP from a party at two ports of one IP is read as two user agents.
  A simulated lane has no such end, its drawn calls placed by a program included: its file is refused.
  The transfer target of a drawn call is on UDP. The runner a `managed` lane starts speaks UDP alone.
  A call pinned for a `b2bua-runner` part to a party over TCP or TLS states its transport, and over TLS the name
  its certificate is for: the runner knows it as a peer of that name. The pin states no address to dial from,
  and the runner dials from the one it took the call at, or the first at the same IP on that transport: such a
  lane is refused where the two sides are at two IP addresses, or at two ports of one transport.
  A party over TCP that does not listen is not reached by a pin: nothing names its connection.
- **What reaches a cell.** A leg of a running cell's call and a request inside one of its
  dialogs reach that cell; so does a request outside any dialog (no To tag, not an ACK), of any
  method, on a Call-ID no dialog holds and no ended cell's call released (an OPTIONS, say), where
  its key names one receiver accepting legs at the address, the cell's called party there. The
  cell judges it by its own rules, during
  its call as in its window: a method a `background` policy of the receiving endpoint states is
  answered by it; a request the call does not expect fails the cell, and no other.
- **Keys in turn.** Two cells bearing one key never run at once: the second waits before its
  run until the first released its keys, its wait charged to no budget and woken by the release,
  never a busy loop. A cell releases its keys not clean where the interpreter's verdict on its
  call (its signalling, read before the media and source checks) did not pass, and each such key
  cools for 64·T1, so a late leg of its call reaches no later cell: a cell held back on a
  cooling key waits it out. A cell failing on media alone completed its call and releases clean. A
  cell told to hang up in its window, its call passed and nothing left open, cools its keys for
  `window_ms`: the window is how long a late leg is awaited.
- **The window.** A cell keeps its keys, its endpoints and its recording for `window_ms` past
  the start of its settle (64·T1 where unstated): what arrives bearing its key in that time is
  the cell's, recorded in its recording and judged as within its settle. A retransmitted request,
  a BYE among them, is recorded in the cell as the retransmission it absorbs, and
  fails nothing; any other request fails the cell. The instant the cell settled the batch writes
  its `settled` line, and the campaign's scheduler gives the cell's slot back then: the next
  cell starts while the window runs on, the verdict still the `cell` line's. A batch whose cells
  bear keys of their own so pays the window once, at its tail: three cells fed one at a time,
  the next on the last one's settle, ran 0.90 s with no window and 2.40 s with a 1.5 s window
  (`pivot-replay` `correlated`). Cells sharing a key run in turn, and each waits out the window
  of the one before it, so each pays a window: a pack gives each case a key of its own (its own
  dialled number, say), or states a short window.
- **What reaches no cell.** A datagram that reaches no running cell fails nothing, neither a
  cell nor the batch's exit: the batch writes it on stderr, `replay batch: correlated to no cell
  (<reason>), key <key|none>: <first line>, Call-ID <id>`, the reason the multiplexer's orphan
  label, or `released-request` and `released-final` for a request or a final the hold-back of an
  ended cell's call took (it draws a retransmitted request's final from what the call sent, as
  the multiplexer does for the load generator). A request no cell and no hold-back takes (orphan
  `no_header`, `unknown_token`, `stray`, or an INVITE on a released Call-ID) draws the response
  of a UA that knows no such call, so the system's transaction ends at once: a `404` with a To
  tag to a request outside a dialog, a `481` to one inside a dialog, nothing to an ACK. Among
  them, whatever key it bears, is a request inside a dialog no running cell holds, an ACK, and a
  request on an ended cell's Call-ID: a late request of a call never reaches the next cell on its
  number. The other orphans (`early`, `call_id_reuse`, `no_route`) are logged only.
- **For a pack's author.** The multiplexer's rules (`sip-mux`, "What a user of the mux holds
  to") bind the batch: a key is released not clean, and cools, unless its call ended by completed
  exchanges; one receiver per address per call, the interpreter's claim picking the leg; behind a
  system that keeps the Call-ID, callers and called parties bind on separate sockets.

A standing lane (`lifecycle = "standing"`, the default) runs against a system the rig neither
starts nor stops. Every step, the RFC audit, the media and every collector its parts feed run as
on a managed lane. It names a `b2bua-runner` part only where its system publishes the gauges of
the batch's cleanup gate (`b2bua_active_calls`, `b2bua_store_calls`, `b2bua_store_sip_index`);
with none, no cell has a `cleanup` line and no gauge is waited for. Where it names none and fixes
its called addresses, its system routes each call itself: the cell's lane block states
`routes_itself`, and no dial carries `X-Api-Call`. With ports the OS places, every dial carries
it, the one routing datum such a system can read. The probe of the corpus lab's lanes
(`lab-host` `lane-checks.ts`, a lane serving a backend) is its own.

`[differences]` states what a lane's system does otherwise than the reference a case was cut
from, so that a cell shows it apart from a failure (§8). Only a header check that did not hold
(`check-failed` on `header(<Name>)`, its op `eq` or `exists`) can be stated: the start line, the
sequence of the messages, a body, a dialled user and a timer are always judged.

- `judged_headers`: where it is stated, a header check on any other header is a difference of
  the class a `[[differences.classes]]` entry (`name`, `headers`, `reason`) holds the header
  in, for that reason, else of the class `unjudged-header`, for the reason `unjudged` states;
  the two are stated together, and the list holds From, To, Call-ID and CSeq, which identify
  the dialog (RFC 3261 §8.1.1, §12). A header stands in one class at most, never a judged one.
- `[[differences.named]]`: a known design difference on a judged header, `adds` the tokens the
  system's list carries beside every token the step's failing rows of the header state; a list
  lacking a token, or holding one neither the rows nor `adds` name, still fails.
- `[[differences.leaves_out]]`: a shape of case the lane does not replay; such a cell is
  skipped `excluded: <shape> on <lane>: <reason>`, a case run on its own too. The shapes the
  base reads: `invite-resent-after-challenge`, a leg sending a dialog-creating INVITE after it
  took a 401 or a 407 to its dialog-creating INVITE (RFC 3261 §22.2), on one path of the
  document, each branch of an alternative read apart.
- `delta_list`: the name of the lane list of the pack's ready delta classifier (§16 `[deltas]`)
  a cell's failures the table leaves are classified by (§8); a lane naming one where the pack
  names no lists, or one that does not load, is held out, and no other.

Header names compare as RFC 3261 §7.3.1 reads them, letter case aside and a compact form as its
full name. The loader refuses a header stated twice so read, `judged_headers` empty or without
one of the dialog's four, a named difference on a header `judged_headers` leaves out, a class
on a judged header, a header in two classes, a name or a shape stated twice, a shape the base
does not read, and a reason over 300 characters. A lane stating no `[differences]` judges every failure as before.

A case states the planes it injects (`planes`, beside its document: `signalling`, `media`, or
both; `signalling` where it states none, and `signalling` beside `media` where it states
`media` alone, since the signalling sets up the call the media rides; a cut case states
`media` where its document holds a stream). The runner injects a case's signalling; on a hosted
lane whose target carries media it rewrites every description onto the endpoints' own
addresses and ports, and replays a case asking for media in shape mode (`PCAP2TEST_PIVOT_V3.md`
§12.1), which writes `media.json` into the cell's bundle. Every judged cell carries one
informative line of the rig's, `planes`: `expected` what its case asks for, `seen` what the
lane exercised; `pass` for a case asking for its signalling alone, and for one asking for media
whose bundle holds a `media.json` that reads (saying the mode and the streams played and not
played); else `not-checkable` with `media not exercised on this lane` where the target carries
no media, `media not replayed: the cell's bundle holds no media.json` (or why it does not read)
where it does. The line decides nothing: a cell whose media was not exercised runs its
signalling, sends no media around the target, and does not fail for it; what decides of the
media is the replay's own `media` line.

`[media]` states how a hosted lane's shape-mode media is judged. `judged_by = "packets"`, the
default, matches each packet sent to one heard by its RTP numbering; `judged_by = "audio"` holds
the audio each listener played out to the audio each stream sent, so a system that re-originates
or transcodes RTP is followed (`PCAP2TEST_PIVOT_V3.md` §12.1). `playout_depth_ms`, read under
`audio` alone, is the listener's playout buffer, the receiver's own where it is not stated. The
lane block of a cell played in shape mode then states `media_judged_by = "audio"` and the depth
where stated. The table says nothing on a lane whose target carries no media, and
`playout_depth_ms` without `judged_by = "audio"`. A lane stating no `[media]` emits
its block as before.

`[fuzz]` lets a fuzz job run on a lane (ADR-0092 item 15, `docs/testing/callfuzz.md`). Its form is that of the
lane's clock, and a key of the other form refuses the file. On the simulated clock `generator` names the program
that hosts the system and places the calls: nothing stands, no lock is taken, and a program that is not there
refuses the job. On the real clock the lane's locks cover the three addresses of the generator; two of them on one address, or one on port 0, refuse
the file. The generator pins each call to the called
address by `X-Api-Call`, but on a standing lane with fixed called addresses and no `b2bua-runner` part, whose
system routes the call itself.

```toml
[media]
judged_by = "audio"            # packets | audio
playout_depth_ms = 120         # under audio alone
```

A part file `targets/<kind>/<name>.toml` is validated against `parts/<kind>.schema.json` of the
path, a JSON Schema whose root is an object, written in the Draft 2020-12 subset Effect's importer
translates: a keyword outside it refuses the schema, naming its JSON Pointer. Before it is
validated, each of its strings' `${VAR}` and `${VAR:-default}` (a default holds no `{` or `}`)
is read once from the environment the lanes are loaded in, so every reader of the part (the
pack's reading, a collector's context) sees one value; `$${` writes a literal `${`, and a `${`
that opens neither form refuses the file. A reference to a variable unset or empty with no
default holds out the lanes naming the file, and no other: a run naming one of them is
refused, naming the file, the dotted key and the variable. A refusal of a part file
names the file and the dotted field. Several lanes may name one file. The schema's root keyword `x-siprig` states what the base reads of the kind:

```json
"x-siprig": {
  "shared": true,
  "capabilities": { "records-readable": { "reader": true }, "records-writable": { "mode": ["append", "reset"] } }
}
```

- `shared`: the lanes of one job name one file of the kind, or none on every lane.
- `capabilities`: what a part of the kind gives the lane, each when the fields it lists hold:
  `true` for present, a list for one of those values. It names no capability the base derives.

A lane's capabilities derive from its clock and backend mode (`scripted-routing` where the rig
serves the backend or the lane is simulated, `routing-visible` where it also relays it,
`real-clock` or `paused-clock`), from its parts, and `operation:<name>` for each name its
`[operations]` binds. A binding to an operation the path does not define, or whose `needs` the
lane's parts lack, refuses the lane.

`[not_checked]` names verification lines, each with a non-empty reason, that read `not-checked`
on the lane's cells and batches (§8). A name is one a collector or judge of the path answers,
or one the pack's lanes answer in process that its replay neither runs nor charges on such a
lane (the pack's lane reading states them; the plain replay binary runs its `cleanup` on every
lane and states none); any other name says nothing. The lane is refused for `call`,
`rfc-audit` and the base's own lines (`case-check`, `run`, `reclassifier`, `end-gate`, `input`). Unlike `[collectors] exclude`, it may name a `required`
collector or pre-check: the lane says so, and the details show it.

## 13. The registration seam

| A product registers | Called |
|---|---|
| its backend double | per batch, to serve or relay the system's decision requests |
| its simulated system under test | per cell on a simulated lane |
| in-process verifications | at a cell's end and at a batch's drain; each answers lines |
| exports and keys | at a cell's end and at a batch's drain |

A product builds its own replay binary over `pivot_replay::cli`, registering each simulated
system under the id of its lane; the base's binary registers the plain one under the built-in
lane's. Beside the built-in lane a pack declares simulated lanes of its own, each a lane file on
the simulated clock (`lane-view.ts` `declaredOf`): its run-spec names it, the binary runs the
system registered under that name and refuses a name it registers none under; it states its own
timers, order and `[pacing.campaign]`, never a known bug or another pacing knob. The pack ships
its binary in its image and names it to the base's runs (`REPLAY_BIN`).

How a managed lane stands its system under test stays a module of the pack's deployment.
With nothing registered, the base hosts a real lane itself (`ts/siprig` `base-hosted-lane.ts`):
the upstream B2BUA runner, its addresses a `b2bua-runner` part's, `[backend] mode =
"none"`, the cells in the plain binary's batch process (`pivot-replay batch`), each call's
b-leg pinned to its cell's callee by the dial's `X-Api-Call`. Each file the runner writes is a
`{ file }` part of its own, which only a managed lane names and a plug-in reading it needs: the
`runner-log` part's file takes the runner's output; the `runner-pid` part's names the runner
while it runs, where an operation acting on it finds it; the `sip-capture` part's pcapng file
takes each SIP datagram (`B2BUA_CAPTURE`, `sip-net` `CaptureEndpoint`), a packet capture with no
privilege and no tool, started afresh as the base stands the runner on the lane it holds; the `cdr-file` part's takes each call's record, a JSON line each
(`B2BUA_CDR_FILE`, `b2bua-runner-kit` `FileCdrWriter`). The base's
campaign run (`siprig-campaign run`) runs a pack's campaign: the one named after the pack, one
its manifest declares (§16 `[campaign.<name>]`), or one of the workspace's `rig.toml`, which stands
in place of the pack's of its name; the run names its setup (`--setup`) where the campaign states none.

## 14. The minimal case form

```ts
defineBasicCase({
  title: "alice calls bob",
  shape: "basic_call",          // or "invite_reject"
  caller: "sip:alice@atlanta.example.com",
  callee: "sip:bob@biloxi.example.com",
  params: { ringsMs: 40, holdsMs: 200, ends: "caller" },   // optional, the defaults
  final: [{ field: "status", eq: 200 }],
  claims: { "call-records": { count: 1 } },
  tags: ["disruptive"],                                    // optional
  planes: ["signalling", "media"],                         // optional (§11)
  steps: [{ operation: "restart-worker", at: "answered" }] // optional
})
```

`@sip/basic-case` compiles it to one cell: a pivot v3 document between a caller
leg `A` and a callee leg `B`, its id the title's slug, replayable on every lane
(`lanes: {"*": "ok"}`), its CDR expectation left to the claims
(`postconditions.cdr.absent: "claims"`). `basic_call` rings for `params.ringsMs`, answers, ACKs,
stays up for `params.holdsMs` (650 ms by default where it asks for media: both parties talk until
just before the end) and ends with a BYE from the party `params.ends` names (the caller by default);
`invite_reject` answers the INVITE with `params.status` (486 by default), a
status RFC 3261 lets stand without a header beside it and a proxy relays as
sent (never 503, relayed as 500, §16.7). The `final` checks land
on the caller's final. The `tags` ride beside the document. A step injects its operation (§7)
at `reached` (the INVITE reached the callee) or, in `basic_call`, `answered` (the callee
received the ACK of its 200), one step per point. A step at `answered` may state `forgets: true`:
the system loses the call to it, so each party ends its leg with a BYE the system answers 481
(RFC 3261 §15.1.2), the hanging-up party first. A key the form does not name, an address that is no
`sip:`/`sips:` URI naming a user, a title naming no cell, or a final status
the shape does not end with is refused when the case is defined.

## 16. The pack manifest

```toml
schema  = "pack.v1"
name    = "reference"
title   = "siprig reference"
wrapper = "rigref"
component = "rigref"           # the product's component name; absent, the pack's name
[image]
packages = []                  # OS packages the pack's image adds
binaries = "./bin"             # product binaries, the replay one included when it registers
setup = "./image/setup"        # run once while the image builds, in the pack's tree
[provision]
run = ""                       # empty: no provisioning
[cases]
sources = ["./cases.ts"]       # modules that yield compiled cells
[campaign.calls]               # a campaign the base's site lists and starts, its own run history
title = "the calls"            # absent, its name
sources = ["./cases.ts"]       # read as a run's --sources reads them
lanes = ["reference"]          # absent, every lane
[modules]
deployment = "./deployment.ts" # the pipeline and corpus seams the pack fills
lanes = "./lanes"              # default lane and part files
session = "./session.ts"       # what the pack adds to an agent's session (ADR-0092 item 16)
imports = ["@example/pack/kit.ts"] # its modules a session and a case file import by name
[deltas]
lists = "./deltas"             # the lane lists of the ready classifier over the generic delta rows (ADR-0062)
[decides]
extraction = ["./anonymiser"]  # the pack's paths whose content decides an extraction
cut = ["./rules"]              # and a cut: a change under one re-runs the step
```

A module of `imports` is stated by its name, `<package>/<path>`, resolved from the pack's directory: the
pack's own package, which exports it, or one it depends on.

Every path the manifest names exists in the pack's tree when the rig path loads it, but a
campaign's sources: a pack's own campaign verb may resolve them itself.

The image kit (`tooling/siprig/`, its README) builds the pack's image `<name>-rig:<tag>`
from the base image `siprig:<tag>`: the `[image]` packages, the binaries ahead of the
base's commands on `PATH` (one of the same name replaces it), the tree and the setup, and
the wrapper named by `wrapper`. It reads the tree as the image receives it (the checkout's
files, ignored ones left out) and refuses, before any build and naming the key, a manifest
the rig path refuses, a named path that tree lacks or that leads out of it, a binaries path
that is no directory or holds a link to nothing, a setup that is no executable, and a
package that is no Debian package name.

A case source is a module whose default export is an array of compiled cells
(`@sip/rig` `CompiledCell`: id, case, sub-case, title, the pivot v3 document,
its resources by path, its claims, its tags, its planes). `CaseSource.load` refuses, naming the
module, one that does not load, an export that is no such array, a cell that
does not decode, a body naming a resource the cell does not carry, and two
cells of one id. The module may export `checks` beside them, a check in code by case (ADR-0092
item 13). A module, not a glob: a pack keeps its own case form and
compiler behind the module, and the runner reads compiled cells alone.

## 17. The reference pack

| Sample | Seam it exercises |
|---|---|
| `sut-log`, a batch collector cutting the B2BUA's log per cell | bracket, state directory, a lock, `log` attachment |
| `capture`, a batch collector cutting the B2BUA's packet capture per failed cell | `file` and `table` attachments, `on-failure` |
| `call-records`, a batch collector reading the B2BUA's record file, with its judge | claim, join, judge, `records` and `diff` attachments, a lock |
| `calls-ended`, a delayed cell collector reading whether the worker still serves the cell's calls | delay, the lane not held, `json` and `link` attachments |
| `restart-worker`, an operation on the reference lane | operation, `setup`, a case step |
| `alice-calls-bob` and `bob-is-busy` | the minimal case form and both shapes |
| a simulated lane exporting its records | export, the plain replay binary |
| `session`, a shape and an example for an agent's session; the call kits | the session module and `imports` (ADR-0092 item 16) |
| one capture of a forked call with reliable provisionals, recorded through the B2BUA runner, the forking made by the callee side | ingest with the identity extraction, cut by the base's case generator, replay of the cut as a case source |

Names, numbers and addresses are those the RFCs reserve for examples.
