/**
 * A fuzz job on a lane: the lane held and its system up as for a run
 * (`fuzz-lane.ts`), the generator's calls placed and counted on the job's
 * row, then judged, the ways they failed on the job's log. A stop ends the
 * calls first, then the system, and judges nothing: a call cut short says
 * nothing of the system.
 */
import { progressOf } from "@sip/campaign-runner/job"
import type { ExitCode } from "@sip/campaign-runner/run"
import { Connections } from "@sip/contracts"
import { Locks } from "@sip/corpus"
import type { Jobs } from "@sip/store"
import * as Console from "effect/Console"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as path from "node:path"
import { FuzzGenerator } from "./fuzz-generator.ts"
import { type Fuzzed, FuzzLane } from "./fuzz-lane.ts"
import { FuzzRun } from "./fuzz-run.ts"
import { unlostOf } from "./lane-suspicions.ts"

/** The word its lines start with. */
export const VERB = "siprig-fuzz"

/** The directory of the run of a job whose record is in `jobDir`. */
export const directoryOf = (jobDir: string): string => path.join(jobDir, "fuzz")

const say = (line: string) => Console.log(`${VERB}: ${line}`)

const counted = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`

/** What a run that did not judge what the parties of its calls heard says beside its result. */
export const SILENT = "audio not checked"

/** The ways the calls of a judged run failed, as the job's log and page show them, and whether their audio was `checked`. */
export const linesOf = ({ failed, placed, signatures }: FuzzRun.Judged, { checked }: { readonly checked: boolean }): ReadonlyArray<string> => [
  (failed === 0 ? `${counted(placed, "call", "calls")}, none failed` : `${failed} of ${counted(placed, "call", "calls")} failed, in ${counted(signatures.length, "way", "ways")}`) +
  (checked ? "" : `, ${SILENT}`),
  ...signatures.map(({ count, line, seed }) => `  ${counted(count, "call", "calls")}, first seed ${seed}: ${line}`)
]

/** The calls of `ask` placed on the lane by `binaries`, its programs, as the job `id`, whose run is in `dir`; 1 where one failed. */
export const run = Effect.fn("FuzzJob.run")(function*(
  jobs: Jobs.Interface,
  id: number,
  fuzzed: Fuzzed,
  ask: FuzzGenerator.Ask,
  binaries: FuzzGenerator.Binaries,
  dir: string
) {
  const { lane } = fuzzed
  const progress = progressOf(jobs, id)
  yield* (yield* FileSystem.FileSystem).makeDirectory(dir, { recursive: true })
  yield* FuzzGenerator.prepared(fuzzed, dir)
  yield* progress.planned(ask.calls)
  yield* say(`${counted(ask.calls, "call", "calls")}${fuzzed.placedBy === "program" ? "" : ` at ${ask.cps} a second`} on ${lane.id}, seed ${ask.seed}${ask.cells === "" ? "" : `, cells ${ask.cells}`}: ${dir}`)
  const waits = (whom: string | undefined) => Effect.andThen(progress.waiting(whom), whom === undefined ? Effect.void : say(`waits for ${whom}`))
  const { box, system } = yield* FuzzLane.held(lane, `fuzz job ${id}`, path.dirname(dir), { waitMs: Locks.DEFAULT_WAIT_MS }, waits)
  const unlost = fuzzed.placedBy === "program" ? undefined : unlostOf(fuzzed.lane, fuzzed.fuzz, FuzzGenerator.cellsOf(fuzzed.fuzz.cells ?? "", ask.cells))
  if (unlost !== undefined) yield* say(`warning: ${unlost}`)
  const over = Effect.flatMap(FuzzRun.counter(dir), progress.judged)
  const { code, said } = yield* Effect.raceFirst(
    FuzzGenerator.ran(binaries.generator, FuzzGenerator.argsOf(fuzzed, ask, dir), { CALLFUZZ_DRAWS: path.join(dir, "draws.jsonl") }),
    Effect.forever(Effect.andThen(Effect.sleep("1 second"), over))
  )
  yield* over
  if (code !== 0) return yield* new FuzzGenerator.GeneratorFailed({ detail: `the generator ended with exit ${code}: ${said.trim().split("\n").slice(-5).join("\n")}` })
  yield* Effect.forEach(Connections.linesOf(yield* FuzzRun.connections(dir)), say)
  const heard = path.join(dir, FuzzGenerator.AUDIO)
  if (ask.audio && !(yield* (yield* FileSystem.FileSystem).exists(heard))) {
    return yield* new FuzzGenerator.GeneratorFailed({ detail: `${heard}: ${binaries.generator} was asked for the calls' audio and wrote none` })
  }
  const died = system?.died()
  if (died !== undefined) yield* say(`the system ended during the calls: ${died}`)
  for (const { message } of yield* box) if (message !== undefined) yield* say(message)
  const read = yield* FuzzGenerator.ran(binaries.reader, ["judge", dir])
  if (read.code !== 0) return yield* new FuzzGenerator.GeneratorFailed({ detail: `the calls are not judged: ${read.said.trim()}` })
  const judged = yield* FuzzRun.judged(dir)
  yield* Effect.forEach(linesOf(judged, { checked: ask.audio }), say)
  if (judged.failed > 0) yield* say(`each way, with a call drawn: ${path.join(dir, "TRIAGE.md")}`)
  return (judged.failed === 0 && died === undefined ? 0 : 1) satisfies ExitCode as ExitCode
})

export * as FuzzJob from "./fuzz-job.ts"
