/**
 * A preparer's run for one batch of a managed lane (`preparer.ts`): its
 * directory emptied, the `context.v1` file written (the lane, the batch's
 * cells as `planned`, each `case` its case directory, and its params), then
 * `prepare` run within its bound, as every executable of the path runs
 * (`executable.ts`). What it wrote into `SIPRIG_OUT` is the batch's:
 *
 * - `runner.env`: the variables the lane's system is stood with, one
 *   `NAME=value` a line, a blank line or one opening `#` aside;
 * - `overlays/<cell>.json`: a partial run overlay (a JSON object) the cell
 *   runs with over the one its lane compiles;
 * - `unrunnable/<cell>.json`: `{ "reason": … }`, the cell not runnable on
 *   the lane, skipped with that reason.
 *
 * A `prepare` that does not exit 0, or an output that does not read, fails
 * the batch, naming the last line of its log.
 */
import * as Clock from "effect/Clock"
import * as Effect from "effect/Effect"
import * as Schema from "effect/Schema"
import * as fs from "node:fs"
import * as path from "node:path"
import * as Context from "./context.js"
import * as Executable from "./executable.js"
import type * as Lanes from "./lanes.js"
import * as Preparer from "./preparer.js"
import type * as RigPath from "./rig-path.js"

/** The file of the variables the system is stood with. */
export const RUNNER_ENV = "runner.env"
/** The directory of the cells' partial overlays. */
export const OVERLAYS = "overlays"
/** The directory of the cells not runnable on the lane. */
export const UNRUNNABLE = "unrunnable"

/** One cell of the batch: its id and its case directory. */
export interface Cell {
  readonly id: string
  readonly case: string
}

/**
 * What a preparer runs over: the preparer, the lane, the batch's cells, its
 * own directory and the params the replay states, over the manifest's; a
 * param the manifest does not declare a string of refuses the batch
 * (`Preparer.paramsRefusalOf`).
 */
export interface Batch {
  readonly preparer: RigPath.Defined<Preparer.Preparer>
  readonly lane: Lanes.Loaded
  readonly cells: ReadonlyArray<Cell>
  readonly dir: string
  readonly params?: Readonly<Record<string, string>>
}

/** What `prepare` wrote for the batch. */
export interface Prepared {
  readonly variables: Readonly<Record<string, string>>
  /** Per cell id, its partial run overlay. */
  readonly overlays: ReadonlyMap<string, Readonly<Record<string, unknown>>>
  /** Per cell id, why it is not runnable on the lane. */
  readonly unrunnable: ReadonlyMap<string, string>
}

/** Why a batch's preparer did not prepare it. */
export class PrepareFailed extends Schema.TaggedError<PrepareFailed>()("Rig.PrepareFailed", {
  preparer: Schema.String,
  reason: Schema.String
}) {
  override get message(): string {
    return `preparer ${this.preparer}: ${this.reason}`
  }
}

const VARIABLE_LINE = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/

/** The variables `text` states, or the first line that states none. */
export const variablesOf = (text: string): { readonly variables: Readonly<Record<string, string>> } | { readonly bad: string } => {
  const variables: Record<string, string> = {}
  for (const line of text.split("\n")) {
    if (line.trim() === "" || line.startsWith("#")) continue
    const match = VARIABLE_LINE.exec(line)
    if (match === null) return { bad: line }
    variables[match[1]!] = match[2]!
  }
  return { variables }
}

/** The JSON objects of `dir`'s `<cell>.json` files, by cell id; none where it does not exist. */
const objectsIn = (dir: string): ReadonlyMap<string, Readonly<Record<string, unknown>>> => {
  if (!fs.existsSync(dir)) return new Map()
  return new Map(fs.readdirSync(dir).filter((name) => name.endsWith(".json")).map((name) => {
    const value = JSON.parse(fs.readFileSync(path.join(dir, name), "utf8")) as unknown
    if (typeof value !== "object" || value === null || Array.isArray(value)) throw new Error(`${path.join(dir, name)} holds no JSON object`)
    return [name.slice(0, -".json".length), value as Readonly<Record<string, unknown>>] as const
  }))
}

/** What the preparer wrote under `out`. */
const preparedIn = (out: string): Prepared => {
  const envFile = path.join(out, RUNNER_ENV)
  const read = fs.existsSync(envFile) ? variablesOf(fs.readFileSync(envFile, "utf8")) : { variables: {} }
  if ("bad" in read) throw new Error(`${envFile}: no NAME=value line: ${JSON.stringify(read.bad)}`)
  const unrunnable = new Map([...objectsIn(path.join(out, UNRUNNABLE))].map(([cell, said]) => {
    const reason = said["reason"]
    if (typeof reason !== "string" || reason === "") throw new Error(`${path.join(out, UNRUNNABLE, `${cell}.json`)} states no reason`)
    return [cell, reason] as const
  }))
  return { variables: read.variables, overlays: objectsIn(path.join(out, OVERLAYS)), unrunnable }
}

/** The last line `log` holds, or that it holds none. */
const lastLineOf = (log: string): string => {
  const lines = fs.existsSync(log) ? fs.readFileSync(log, "utf8").split("\n").filter((line) => line.trim() !== "") : []
  return lines.at(-1) ?? "its log holds no line"
}

/** Runs `batch`'s preparer and reads what it wrote. */
export const prepare = (batch: Batch): Effect.Effect<Prepared, PrepareFailed> =>
  Effect.gen(function*() {
    const failed = (reason: string) => new PrepareFailed({ preparer: batch.preparer.name, reason })
    const unheld = Preparer.paramsRefusalOf(batch.preparer.manifest, batch.params ?? {})
    if (unheld !== undefined) return yield* failed(`params.${unheld}`)
    const layout = { state: path.join(batch.dir, "state"), out: path.join(batch.dir, "out"), context: path.join(batch.dir, "context.json") }
    const log = path.join(batch.dir, "prepare.log")
    const start = { lane_ms: yield* Clock.currentTimeMillis, wall_ms: Date.now() }
    yield* Effect.try({
      try: () => {
        fs.rmSync(batch.dir, { recursive: true, force: true })
        fs.mkdirSync(layout.state, { recursive: true })
        fs.mkdirSync(layout.out, { recursive: true })
        const context: Context.Context = {
          schema: Context.SCHEMA,
          scope: "batch",
          window: { start },
          cells: [],
          planned: batch.cells.map((cell) => ({ id: cell.id, case: cell.case, lane: batch.lane.id, claims: {} })),
          lane: Context.laneOf(batch.lane),
          params: { ...batch.preparer.manifest.params, ...batch.params }
        }
        fs.writeFileSync(layout.context, `${JSON.stringify(context, null, 2)}\n`)
      },
      catch: (cause) => failed(`its directory ${batch.dir} not laid out: ${cause instanceof Error ? cause.message : String(cause)}`)
    })
    const ended = yield* Executable.run({
      dir: batch.preparer.dir,
      file: batch.preparer.manifest.run.prepare,
      ...layout,
      step: "prepare",
      timeoutMs: Preparer.prepareMsOf(batch.preparer.manifest),
      log
    })
    if (!Executable.succeeded(ended)) return yield* failed(`prepare ${Executable.describe(ended)}: ${lastLineOf(log)}`)
    return yield* Effect.try({
      try: () => preparedIn(layout.out),
      catch: (cause) => failed(`what prepare wrote does not read: ${cause instanceof Error ? cause.message : String(cause)}`)
    })
  })
