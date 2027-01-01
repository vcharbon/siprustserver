/**
 * The `container-log` collector: at `collect`, for each cell of the batch,
 * what docker logged of the container the lane's `container` part names from
 * the cell's start to {@link MARGIN_MS} past its end, written under
 * `SIPRIG_OUT` and attached to the cell as a `log`. Any other step does
 * nothing. It answers no verification; a container docker does not know
 * fails the step, naming it.
 *
 * It needs no library: node runs it with its types stripped, it reads the
 * step's variables and `context.v1` itself, and answers in the lines
 * `@sip/rig` `CollectorLines` states, on stdout.
 */
import { spawnSync } from "node:child_process"
import * as fs from "node:fs"
import * as path from "node:path"

/** The part kind naming the container. */
const PART = "container"

/** How long past a cell's end its log runs, in ms: what the system logs of the call's end after the endpoints saw it. */
const MARGIN_MS = 1000

/** What the collector reads of a cell in `context.v1`. */
interface Cell {
  readonly id: string
  readonly timeline: { readonly start: { readonly wall_ms: number }; readonly end: { readonly wall_ms: number } }
}

/** What the collector reads of `context.v1`. */
interface Context {
  readonly cells: ReadonlyArray<Cell>
  readonly lane?: { readonly parts: Readonly<Record<string, { readonly value: Readonly<Record<string, unknown>> }>> }
}

/** The variable `name`, or the step refused naming it. */
const variable = (name: string): string => {
  const value = process.env[name]
  if (value === undefined || value === "") throw new Error(`${name} is not set`)
  return value
}

/** `ms` after the epoch as docker's `--since` and `--until` read it: seconds, to the millisecond. */
const instantOf = (ms: number): string => (ms / 1000).toFixed(3)

/** What docker logged of `container` from `startMs` to `endMs`, its standard output and error in turn. */
const logOf = (container: string, startMs: number, endMs: number): string => {
  const read = spawnSync("docker", ["logs", "--since", instantOf(startMs), "--until", instantOf(endMs), container], {
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024
  })
  if (read.error !== undefined) throw read.error
  if (read.status !== 0) throw new Error(`docker logs ${container}: exit ${read.status}: ${read.stderr.trim()}`)
  return read.stdout + read.stderr
}

const main = (): void => {
  if (variable("SIPRIG_STEP") !== "collect") return
  const context = JSON.parse(fs.readFileSync(variable("SIPRIG_CONTEXT"), "utf8")) as Context
  const container = context.lane?.parts[PART]?.value["name"]
  if (typeof container !== "string") throw new Error(`the lane's ${PART} part names no container`)
  const out = variable("SIPRIG_OUT")
  for (const cell of context.cells) {
    const file = `${cell.id}.log`
    fs.writeFileSync(path.join(out, file), logOf(container, cell.timeline.start.wall_ms, cell.timeline.end.wall_ms + MARGIN_MS))
    const line = { attachment: { kind: "log", title: `the log of ${container} over the call`, file }, cell: cell.id }
    process.stdout.write(`${JSON.stringify(line)}\n`)
  }
}

try {
  main()
} catch (error) {
  process.stderr.write(`container-log: ${error instanceof Error ? error.message : String(error)}\n`)
  process.exitCode = 1
}
