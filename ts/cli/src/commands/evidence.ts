/**
 * `evidence` — triage evidence in one command: cut then replay, for a session
 * that wants both.
 *
 *   evidence <capture>.pcap.gz...       # targeted: a new run, the cut reused while current
 *   evidence --case ID <capture>        # one call: a cases run, the cut reused while current
 *   evidence --force-recut <capture>    # targeted: a fresh cut, whatever stands
 *   evidence --known [--strict]         # pending registry records + current failures
 *   evidence --all                      # the whole standing cut: the no-regression sweep
 *
 * `--known` replays the queue of what already fails, so a capture of it that
 * errors is the queue's own: it exits 0 with the closing summary, and 1 only
 * under `--strict` (the CI meaning), as the replay command does
 * (`errorsFail`). `--case` takes any cited form of a case id
 * (`case-selection.ts`).
 *
 * A named capture, whole or per call (`--case`), takes the campaign's
 * staleness rule (`@sip/corpus` `cut-staleness.ts`): a capture whose standing
 * cut came from this cut code and is no older than its artifacts is replayed
 * off that cut, and one that is stale or never cut is cut again, saying why;
 * `--force-recut` cuts a current one. A derived universe cuts. A named
 * capture the artifact store does not hold yet, found under a pcap root, is
 * ingested first, saying so (`@sip/corpus` `ingest/adopt.ts`), and then cut
 * as a never-cut one.
 *
 * The two phases are separate commands for a reason — one cut feeds as many
 * lanes at once as the host has. This composes them for the common case: one
 * capture, one lane, one answer. Its `--concurrency` and `--batch` serve the
 * cut too, so unstated they are the generic defaults; an unstated pace is the
 * lane's (`options.ts`).
 *
 * The replay is pinned to the prep the cut just opened, so this command answers
 * for the documents it cut and for no others, whatever else lands beside it.
 * What the cut refused lands in `<stem>/<capture>/excluded.json` under the
 * session tree, and each replay in a `run<id>` holding its cells, their
 * run-specs and its own index; the id comes from the store, so no two replays
 * collide on a run directory. The lane's job pre-checks run once the lane is
 * taken, before the cut (`@sip/corpus` `pre-checks.ts`): a refusal of theirs
 * exits 2 with its message.
 */
import { neverCut } from "@sip/corpus/cut/cut-staleness"
import { afterSweep } from "@sip/corpus/housekeeping/cleanup"
import * as Adopt from "@sip/corpus/ingest/adopt"
import { errorsFail } from "@sip/corpus/options"
import * as Population from "@sip/corpus/population"
import * as ReplayBuild from "@sip/corpus/replay/build"
import { prepOf, workAsOf } from "@sip/corpus/replay/evidence-prep"
import { cellsOf, planWork } from "@sip/corpus/replay/plan"
import * as Session from "@sip/corpus/session"
import { phase as replay, report } from "@sip/corpus/replay/replay"
import * as ReplaySummary from "@sip/corpus/report/replay-summary"
import { label, type Selection, workList } from "@sip/corpus/universe"
import * as Console from "effect/Console"
import * as Effect from "effect/Effect"
import { Command, Flag } from "effect/unstable/cli"
import type { CliFacts } from "../facts.js"
import { triageFlags, type TriageInput } from "../flags.js"
import { wrapped } from "../help.js"
import { cutAndReplayOptionsOf, USAGE_TAIL } from "../options.js"
import * as Refusals from "../refusals.js"
import { exit } from "../runner.js"
import * as CaseSelection from "./case-selection.js"

export const flags = (facts: CliFacts) => ({
  ...triageFlags(facts),
  summary: Flag.boolean("summary").pipe(
    Flag.withDescription("Close with one line per cell: its first failing step beside the call's current run"),
    Flag.withDefault(false)
  )
})

type Input = TriageInput & { readonly summary: boolean }

/**
 * The selection the work list is read with before the cut: a named list
 * holding a capture no cut has taken reads with no span bound, that capture
 * having no span yet; `workAsOf` applies the bound once the cut stands.
 */
const unboundUntilCut = Effect.fn("Evidence.unboundUntilCut")(function*(selection: Selection) {
  if (selection.universe !== "named" || selection.maxSpanSeconds === undefined) return selection
  const uncut = yield* neverCut(selection.positional)
  return uncut.length === 0 ? selection : { ...selection, maxSpanSeconds: undefined }
})

const main = Effect.fn("Evidence.main")(function*(facts: CliFacts, input: Input) {
  const asked = yield* cutAndReplayOptionsOf(input)
  const away = yield* Refusals.environment(facts, asked.lane, asked.selection.universe, asked.dryRun)
  if (away !== null) {
    yield* Console.error(`[evidence] refused: ${away}`)
    return 2
  }
  const read = yield* CaseSelection.resolve(asked.selection, facts.refusalWhy)
  if (read._tag === "refused") {
    yield* Console.error(`[evidence] refused: ${read.why}`)
    return 2
  }
  const unstated = yield* Refusals.lane(asked.lane)
  if (unstated !== null) {
    yield* Console.error(`[evidence] refused: ${unstated}`)
    return 2
  }
  const census = yield* Refusals.census(facts, asked.paths)
  if (census !== null) {
    yield* Console.error(`[evidence] refused: ${census}`)
    return 2
  }
  const planned = yield* Adopt.plan(asked.paths, read.selection, "evidence")
  if (planned._tag === "refused") {
    yield* Console.error(`[evidence] refused: ${planned.why}`)
    return 2
  }
  const named = { ...read.selection, positional: planned.positional }
  const refused = yield* Population.refusal(asked.paths, named, Adopt.pendingOf(planned))
  if (refused !== null) {
    yield* Console.error(`[evidence] refused: ${refused}`)
    return 2
  }
  const landed = yield* Adopt.land(asked.paths, planned, {
    tag: "evidence",
    concurrency: asked.concurrency,
    dryRun: asked.dryRun
  })
  if (landed._tag === "refused") {
    yield* Console.error(`[evidence] refused: ${landed.why}`)
    return 2
  }
  const options = { ...asked, selection: { ...named, positional: landed.positional } }
  const captures = yield* workList(options.paths, options.lane, yield* unboundUntilCut(options.selection), options.prep)
  if (captures.length === 0) {
    yield* Console.error(
      options.selection.universe === "named"
        ? `usage: ${facts.invocation("evidence")} ${USAGE_TAIL} [--summary]`
        : "[evidence] nothing to do"
    )
    return options.selection.universe === "named" ? 2 : 0
  }
  if (options.dryRun) {
    for (const work of captures) yield* Console.log(label(work))
    return 0
  }
  const what = `${captures.length} capture(s) on ${options.lane}`
  const replayed = yield* Effect.scoped(Effect.gen(function*() {
    yield* ReplayBuild.ready(options)
    const prep = yield* prepOf(captures.map((work) => work.capture), options)
    if (prep._tag === "refused") return prep.why
    const work = yield* workAsOf(captures, options, prep.prep)
    if (work.length === 0) return `the cut under prep${prep.prep} left no call under the span bound`
    const plans = yield* planWork(work, prep.prep, options.concurrency)
    yield* Session.forLoad({ lanes: [options.lane], patience: options.patience }, cellsOf(plans).length, `cutting and replaying ${what}`)
    return yield* replay({ captures: plans, options, prepId: prep.prep })
  })).pipe(
    Effect.catchTag("Session.Held", (held) => Effect.succeed(held.message)),
    Effect.catchTag("PreChecks.Refused", (refused) => Effect.succeed(refused.reason)),
    Effect.catchTag("ReplayDb.UnknownCases", (unknown) => Effect.succeed(unknown.message))
  )
  if (typeof replayed === "string") {
    yield* Console.error(`[evidence] refused: ${replayed}`)
    return 2
  }
  const code = yield* report(replayed, { errorsFail: errorsFail(options.selection.universe, input.strict) })
  if (input.summary) {
    for (const line of yield* ReplaySummary.read(`@sweep:${replayed.sweep}`, options.lane)) yield* Console.log(line)
  }
  // After the locks are given back, never under them: a sweep must not be what
  // the next one queues behind while it tidies.
  yield* afterSweep(options, replayed.outcomes.length)
  return code
})

export const command = (facts: CliFacts) =>
  Command.make("evidence", flags(facts), (input) => main(facts, input).pipe(Effect.flatMap(exit))).pipe(
    Command.withDescription(
      `Cut then replay, for a session that wants both\n\n${
        wrapped(
          "A named capture is cut again only where its cut is stale or missing, or under --force-recut; a new cut " +
            "keeps every case id. --known, --standing and --all cut. The closing lines, the run's files and the exit " +
            `codes are the replay's: ${facts.invocation("replay")} --help.`
        )
      }\n\n${facts.frontDoors}`
    )
  )
