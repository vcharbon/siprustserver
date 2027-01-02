/**
 * `inbox`, the base's INBOX TAKE on the corpus route, what an `inbox` job
 * runs (`@sip/corpus` `JobStart.inbox`, launched by the site for a capture
 * of the workspace's `inbox/`): the files `--file` names, as the job's row
 * recorded them, taken into `pcaps/` (`@sip/lab-host` `InboxTake`) at the
 * level their sidecar or the workspace's `[anonymise] level` states, then an
 * `ingest` job launched over the landed file that cuts what it leaves stale,
 * so a drop reaches the population and the cut with no further step. The base
 * ships no anonymiser: a capture stated at any level but `none` is refused,
 * its files left in the inbox. The row closes `done` once the ingest job is
 * launched, `failed` otherwise, saying why.
 */
import { Flags, Help, IdFlags, Options, Runner } from "@sip/cli"
import * as Discover from "@sip/corpus/ingest/discover"
import * as Job from "@sip/corpus/jobs/job"
import * as JobStart from "@sip/corpus/jobs/job-start"
import { DEFAULT_CONCURRENCY, DEFAULT_MEMORY_MAX } from "@sip/corpus/knobs"
import { InboxLevel, InboxTake } from "@sip/lab-host"
import { Jobs } from "@sip/store"
import * as Console from "effect/Console"
import * as Effect from "effect/Effect"
import * as Schema from "effect/Schema"
import { Command, Flag } from "effect/unstable/cli"
import * as path from "node:path"
import { of as workspaceOf } from "./base-workspace.ts"

/** The files an inbox job's row records (`JobStart.InboxRequest`). */
const RowFiles = Schema.Struct({
  files: Schema.Array(Schema.Struct({ path: Schema.String, size: Schema.Number, mtimeMs: Schema.Number }))
})

/** Why the take does not run: the line, the row or the workspace does not allow it. */
class Refused extends Schema.TaggedError<Refused>()("BaseInbox.Refused", { reason: Schema.String }) {}

/** The files `named` as the row `args` recorded them, in the line's order, or why not. */
export const filesOf = (args: unknown, named: ReadonlyArray<string>) =>
  Effect.gen(function*() {
    const recorded = yield* Schema.decodeUnknownEffect(RowFiles)(args).pipe(
      Effect.mapError(() => new Refused({ reason: "the job's row records no files" }))
    )
    return yield* Effect.forEach(named, (one) => {
      const file = recorded.files.find((held) => held.path === one)
      return file === undefined ? Effect.fail(new Refused({ reason: `the job's row records no file ${one}` })) : Effect.succeed(file)
    })
  })

/** The refusal of a capture stated at `level`, which the base, holding no anonymiser, cannot take. */
export const unanonymised = (level: string): string =>
  `the capture is stated at the anonymisation level ${level}, and the base ships no anonymiser: ` +
  `drop it at level none, or state [anonymise] level = "none" in the workspace's rig.toml`

/** The take of job `job` over `named`, then the ingest job over what landed: the lines it prints. */
const takeAndIngest = (job: number, named: ReadonlyArray<string>, sessions: string) =>
  Effect.gen(function*() {
    const jobs = yield* Jobs.Service
    const row = yield* jobs.show(job)
    if (row === null) return yield* new Refused({ reason: `there is no job ${job}` })
    const files = yield* filesOf(row.job.args, named)
    const layout = workspaceOf(process.env)
    if (layout === undefined) return yield* new Refused({ reason: "no workspace is named: there is no inbox to take from" })
    const first = files[0]
    if (first === undefined) return yield* new Refused({ reason: "an inbox take names the files of its capture (--file)" })
    const stated = yield* InboxLevel.levelOf(first.path, layout.config).pipe(
      Effect.mapError((unreadable) => new Refused({ reason: unreadable.reason }))
    )
    if (stated.level !== "none") return yield* new Refused({ reason: unanonymised(stated.level) })
    const taken = yield* InboxTake.take({
      files,
      places: { inbox: layout.inbox, pcaps: layout.pcaps, seeds: layout.seeds },
      work: path.join(Job.jobDir(sessions, job), "take"),
      anonymiser: "",
      level: stated.level
    }).pipe(Effect.mapError((refused) => new Refused({ reason: refused.message })))
    const capture = Discover.captureOf(path.basename(taken.pcap))
    const started = yield* JobStart.ingest(sessions, {
      paths: [taken.pcap],
      set: [],
      captures: [capture],
      cut: true,
      concurrency: DEFAULT_CONCURRENCY,
      memoryMax: DEFAULT_MEMORY_MAX
    }).pipe(Effect.mapError((refused) => new Refused({ reason: `${taken.pcap} landed, its ingest not started: ${refused.message}` })))
    return [
      `[inbox] ${named.map((one) => path.basename(one)).join(" + ")} taken into ${taken.pcap}`,
      ...JobStart.startedLines("ingest", `${capture} (cut)`, started, "siprig-job")
    ]
  })

/** The base's `inbox` command. */
export const command = Command.make(
  "inbox",
  {
    ...Flags.pathFlags,
    files: Flag.string("file").pipe(Flag.withDescription("A file of the capture, as the job's row records it; repeatable"), Flag.atLeast(1)),
    job: IdFlags.flag("job", "job").pipe(Flag.withDescription("The inbox job's row"))
  },
  (input) =>
    Effect.gen(function*() {
      const { sessions } = yield* Options.pathsOf(Options.overridesOf(input))
      const jobs = yield* Jobs.Service
      const said = yield* takeAndIngest(input.job, input.files, sessions).pipe(
        Effect.catchTag("BaseInbox.Refused", (refused) => Effect.succeed(refused)),
        Effect.tapCause(() => jobs.close(input.job, { status: "failed", exit: 1 }).pipe(Effect.ignore))
      )
      if (said instanceof Refused) {
        yield* Console.error(`[inbox] refused: ${said.reason}`)
        yield* jobs.close(input.job, { status: "failed", exit: 2 })
        return yield* Runner.exit(2)
      }
      for (const line of said) yield* Console.log(line)
      yield* jobs.close(input.job, { status: "done", exit: 0 })
    })
).pipe(Help.described(
  "Take a capture of the workspace's inbox into its pcap root, then ingest and cut it",
  Help.wrapped(
    "What an inbox job runs: the site starts one for each capture dropped in inbox/. Its files go to pcaps/ unchanged, " +
      "then an ingest job with a cut is launched over them. This image holds no anonymiser: a capture stated at any " +
      "level but `none` (its sidecar, else `[anonymise] level` of rig.toml) is refused and left in inbox/."
  ),
  Help.exits({
    0: "taken, and its ingest job launched",
    2: "refused, the job closed failed and saying why"
  })
))

export * as BaseInbox from "./base-inbox.ts"
