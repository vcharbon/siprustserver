/**
 * The generator of drawn calls (docs/testing/callfuzz.md), `callfuzz-loadgen`
 * or the program a simulated lane names, and the reader of its runs
 * (`callfuzz-out`) as processes: where they are, the line a run on a lane has,
 * and how one ends. The reader starts the generator to place a call again, so
 * each leads a process group, and an interruption signals the group: the
 * generator ends its calls by BYE or CANCEL, and nothing goes on before the
 * last process of the group has.
 */
import { type LaneEnd, LaneFuzz, LaneView } from "@sip/rig"
import * as Data from "effect/Data"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as Option from "effect/Option"
import * as Schedule from "effect/Schedule"
import { spawn } from "node:child_process"
import * as path from "node:path"
import { createInterface } from "node:readline"
import { BIN_DIR_VARIABLE } from "./base-lane-hosting.ts"
import type { Called, Fuzzed, InProcess } from "./fuzz-lane.ts"
import { routesItself } from "./runner-part.ts"

/** The variable naming the directory of both binaries, ahead of any other place. */
export const FUZZ_BIN_VARIABLE = "CALLFUZZ_BIN_DIR"

export interface Binaries {
  readonly generator: string
  readonly reader: string
}

/** The binaries `env` names: in {@link FUZZ_BIN_VARIABLE}, else in the prebuilt binaries' directory, else the release build in `checkout`. */
export const binariesOf = (env: NodeJS.ProcessEnv, checkout: string): Binaries => {
  const dir = [env[FUZZ_BIN_VARIABLE], env[BIN_DIR_VARIABLE]].find((one) => one !== undefined && one !== "") ?? path.join(checkout, "target", "release")
  return { generator: path.resolve(dir, "callfuzz-loadgen"), reader: path.resolve(dir, "callfuzz-out") }
}

/** A program that a run needs is not there: `detail` names it, `next` says what to do. */
export class ProgramAbsent extends Data.TaggedError("ProgramAbsent")<{ readonly detail: string; readonly next: string }> {
  override get message(): string {
    return this.detail
  }
}

const isProgram = (file: string) =>
  Effect.flatMap(FileSystem.FileSystem, (fs) => fs.stat(file)).pipe(
    Effect.map(({ mode, type }) => type === "File" && (mode & 0o111) !== 0),
    Effect.orElseSucceed(() => false)
  )

/** The program that the simulated lane of `fuzzed` names: absolute, or the first of its name in the directories of `searched`, a `PATH`. */
const placerOf = Effect.fnUntraced(function*({ fuzz: { generator }, lane }: InProcess, searched: string) {
  const bare = !path.isAbsolute(generator)
  const files = bare ? searched.split(path.delimiter).map((dir) => path.resolve(dir, generator)) : [generator]
  const found = yield* Effect.findFirst(files, isProgram)
  if (Option.isSome(found)) return found.value
  return yield* new ProgramAbsent({
    detail: `the lane ${lane.id} names ${generator} to place its drawn calls, and there is no such program${bare ? " on the PATH" : ""}`,
    next: `Build or install it, or correct generator in the table [fuzz] of ${lane.file ?? lane.id}.`
  })
})

/** The programs of a run on the lane of `fuzzed`, each there: the reader of `binaries`, and its generator or the one the lane names, looked for in `searched`, a `PATH`. */
export const programsOf = Effect.fn("FuzzGenerator.programsOf")(function*(fuzzed: Fuzzed, binaries: Binaries, searched: string) {
  const programs: Binaries = fuzzed.placedBy === "program" ? { ...binaries, generator: yield* placerOf(fuzzed, searched) } : binaries
  const absent = yield* Effect.findFirst([programs.generator, programs.reader], (file) => Effect.map(isProgram(file), (there) => !there))
  if (Option.isNone(absent)) return programs
  return yield* new ProgramAbsent({ detail: `there is no program ${absent.value}`, next: `Build callfuzz-load and callfuzz, or name their directory with ${FUZZ_BIN_VARIABLE}.` })
})

/** What a run places. */
export interface Ask {
  /** The words of the cells to draw among; every cell where empty. */
  readonly cells: string
  readonly calls: number
  /** Calls a second. */
  readonly cps: number
  readonly seed: string
  /** The parties talk, and what each heard is judged. */
  readonly audio: boolean
}

/** Whether the audio of the calls is checked in a run that asks for `asked` on a lane that states `fuzz`: the run's word, else the lane's. */
export const isAudioChecked = (fuzz: Pick<LaneFuzz.Table, "audio">, asked: boolean | undefined): boolean => asked ?? fuzz.audio ?? false

const matchOf = ({ extract, header, match }: LaneFuzz.ByAddress): ReadonlyArray<string> => [
  "--correlate",
  match,
  ...(header === undefined ? [] : ["--correlation-header", header]),
  ...(extract === undefined ? [] : ["--correlation-extract", extract])
]

const termsOf = (cells: string): ReadonlyArray<string> => cells.split(",").map((term) => term.trim()).filter((term) => term !== "")

/** The dimension that `term` keeps values of; undefined where it leaves them out. */
const keptBy = (term: string): string | undefined => /^([^=!]+)=/.exec(term)?.[1]

/** The words of `asked` on a lane whose system passes `passed`: a dimension whose values `asked` keeps is drawn as it says. */
export const cellsOf = (passed: string, asked: string): string => {
  const kept = termsOf(asked).flatMap((term) => keptBy(term) ?? [])
  return [...termsOf(passed).filter((term) => !kept.includes(term.split(/!?=/)[0]!)), ...termsOf(asked)].join(",")
}

/** What the calls of a run that asks for `asked` on a lane that states `fuzz` are drawn among. */
const drawOf = (fuzz: LaneFuzz.Table, asked: string): ReadonlyArray<string> => {
  const cells = cellsOf(fuzz.cells ?? "", asked)
  return [
    ...(cells === "" ? [] : ["--fuzz-cells", cells]),
    ...(fuzz.rates ?? []).flatMap((rate) => ["--fuzz-rate", rate]),
    ...(fuzz.black_box === true ? ["--fuzz-black-box"] : [])
  ]
}

/** The file of a run's directory of what the parties of its calls heard, there where they were asked to talk. */
export const AUDIO = "audio.jsonl"

/** How the generator is told that the media of the party at `end` is SRTP. */
const securedAt = (end: string, srtp: LaneEnd.Secured | undefined): ReadonlyArray<string> =>
  srtp === undefined ? [] : ["--fuzz-srtp", srtp.suites === undefined ? end : `${end}=${srtp.suites.join(",")}`]

const audioOf = ({ lane }: Fuzzed, dir: string): ReadonlyArray<string> => [
  "--fuzz-audio",
  dir,
  "--fuzz-audio-by",
  lane.byAudio === undefined ? "packets" : "audio",
  ...(["caller", "called"] as const).flatMap((end) => securedAt(end, lane.srtp?.[end]))
]

/** The file of a run's directory that says where the generator binds each party ({@link endpointsOf}), absolute: a call placed again reads it from another working directory. */
export const endpointsFile = (dir: string): string => path.resolve(dir, "endpoints.json")

/** How long the generator waits on one message, in milliseconds. */
const RECEIVES_WITHIN_MS = 5000

/** Where the generator binds each party of its calls on the lane, and the system it calls: its `--endpoint-config`. */
const endpointsOf = ({ fuzz, lane }: Called) => {
  const { called, caller, transfer } = LaneFuzz.partiesOf(fuzz)
  return {
    infraShape: "loadgen-mux",
    roles: { alice: caller, bob: called, charlie: transfer, lb: lane.sip.ingress },
    recvTimeoutMs: RECEIVES_WITHIN_MS,
    egress: routesItself(lane) ? "transparent" : "api-call-pin"
  }
}

/** The file of a run's directory that states the parties on connections (`LaneView.fuzzPartiesOf`), absolute as {@link endpointsFile} is. */
const partiesFile = (dir: string): string => path.resolve(dir, "parties.json")

/** Writes in `dir` what {@link argsOf} reads there. */
export const prepared = Effect.fn("FuzzGenerator.prepared")(function*(fuzzed: Fuzzed, dir: string) {
  if (fuzzed.placedBy === "program") return
  const fs = yield* FileSystem.FileSystem
  const written = (file: string, value: unknown) => fs.writeFileString(file, `${JSON.stringify(value, undefined, 2)}\n`)
  yield* written(endpointsFile(dir), endpointsOf(fuzzed))
  const parties = LaneView.fuzzPartiesOf(fuzzed.lane, fuzzed.fuzz)
  if (parties.length > 0) yield* written(partiesFile(dir), parties)
})

/** The address the called parties see the system at, where that is another than it is called at: the ladder of a call reads `sut` there too. */
const calledFromOf = ({ lane }: Called): ReadonlyArray<string> => {
  const address = LaneView.calledFromApart(lane.chain)
  return address === undefined ? [] : ["--system-address", address]
}

/** The system that the calls cross: the endpoints beside it and its addresses, or the lane whose system the program hosts. */
const systemOf = (fuzzed: Fuzzed, dir: string): ReadonlyArray<string> =>
  fuzzed.placedBy === "program" ? ["--lane", fuzzed.lane.id] : [
    ...["--endpoint-config", endpointsFile(dir)],
    ...calledFromOf(fuzzed),
    ...(LaneView.fuzzPartiesOf(fuzzed.lane, fuzzed.fuzz).length === 0 ? [] : ["--parties", partiesFile(dir)]),
    ...matchOf(fuzzed.fuzz)
  ]

/** The generator's arguments for `ask` on the lane of `fuzzed`, its run in `dir`, which is {@link prepared}. */
export const argsOf = (fuzzed: Fuzzed, ask: Ask, dir: string): ReadonlyArray<string> => {
  const seconds = Math.max(1, Math.ceil(ask.calls / ask.cps))
  return [
    ...systemOf(fuzzed, dir),
    ...["--scenario", "fz_cell=1", "--fuzz-seed", ask.seed],
    ...drawOf(fuzzed.fuzz, ask.cells),
    ...(ask.audio ? audioOf(fuzzed, dir) : []),
    ...["--cps", String(ask.calls / seconds), "--duration", String(seconds)],
    ...["--metrics-addr", "127.0.0.1:0", "--background-record-every", "1", "--out-dir", dir],
    ...["--message-records", path.join(dir, "message-log.jsonl"), "--message-records-whole"]
  ]
}

/** Neither binary could be started, or it ended without its result. */
export class GeneratorFailed extends Data.TaggedError("GeneratorFailed")<{ readonly detail: string }> {
  override get message(): string {
    return this.detail
  }
}

export interface Ended {
  readonly code: number | null
  /** Its output, both streams. */
  readonly said: string
}

/** How long the processes of a group have to end: the generator gives its calls ten seconds. */
const STOPS_WITHIN = "15 seconds"

/** Signals the group of `pid`; false where nothing of it is left. */
const signalled = (pid: number, signal: NodeJS.Signals | 0): boolean => {
  try {
    return process.kill(-pid, signal)
  } catch {
    return false
  }
}

/** Ends the group of `pid`: its calls first, and by force where that takes too long. */
const ended = (pid: number): Effect.Effect<void> =>
  Effect.sync(() => signalled(pid, "SIGTERM")).pipe(
    Effect.andThen(Effect.sync(() => signalled(pid, 0)).pipe(Effect.repeat({ while: (left) => left, schedule: Schedule.spaced("50 millis") }))),
    Effect.timeoutOrElse({ duration: STOPS_WITHIN, orElse: () => Effect.sync(() => signalled(pid, "SIGKILL")) }),
    Effect.asVoid
  )

/** `command` run to its end with `args`, `env` over the process's own environment; `heard` takes each line of its output as it comes. */
export const ran = (command: string, args: ReadonlyArray<string>, env: Readonly<Record<string, string>> = {}, heard: (line: string) => void = () => undefined): Effect.Effect<Ended, GeneratorFailed> =>
  Effect.callback<Ended, GeneratorFailed>((resume) => {
    const child = spawn(command, args, { detached: true, stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, ...env } })
    const said: Array<string> = []
    for (const stream of [child.stdout, child.stderr]) createInterface({ input: stream }).on("line", (line) => {
      said.push(`${line}\n`)
      heard(line)
    })
    child.once("error", (error) => resume(Effect.fail(new GeneratorFailed({ detail: `${command} does not start: ${error.message}` }))))
    child.once("close", (code) => resume(Effect.succeed({ code, said: said.join("") })))
    return child.pid === undefined ? Effect.void : ended(child.pid)
  })

/** Why the generator `binary` draws no call among `cells` on the lane of `fuzzed`, or `undefined`: a word that no call spells, words that leave no call. It fails where `binary` ends otherwise than its contract says. */
export const refusalOf = Effect.fn("FuzzGenerator.refusalOf")(function*(binary: string, fuzzed: Fuzzed, cells: string) {
  const { code, said } = yield* ran(binary, [...(fuzzed.placedBy === "program" ? ["--lane", fuzzed.lane.id] : []), ...drawOf(fuzzed.fuzz, cells), "--list-shapes"])
  if (code === 0) return undefined
  const why = /^error: (.*)$/m.exec(said)?.[1]
  return why ?? (yield* new GeneratorFailed({ detail: `${binary} --list-shapes ended with exit ${code}: ${said.trim()}` }))
})

export * as FuzzGenerator from "./fuzz-generator.ts"
