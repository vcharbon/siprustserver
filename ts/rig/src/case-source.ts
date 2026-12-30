/**
 * A case source (ADR-0060 appendix §16): a module `pack.toml`'s
 * `[cases] sources` names, whose default export is the compiled cells it
 * yields, an array of {@link CompiledCell.CompiledCell}. How a source builds
 * them is its own: the base imports the module and reads the array. Its
 * `checks` export, where it has one, holds a check in code by case
 * (ADR-0092 item 13), which each cell of that case carries.
 *
 * A source is refused, naming its file, when it does not load, when its
 * default export is no array, when a cell does not decode or does not hold
 * (`compiled-cell.ts`), when two of its cells state one id, and when its
 * `checks` is no plain record, holds what is no function or names no case of
 * its cells. A cut's output directory is read as a source too ({@link ofCut}):
 * what a capture was cut into replays as the cells of a campaign.
 */
import { Pivot } from "@sip/contracts"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as Result from "effect/Result"
import * as path from "node:path"
import { pathToFileURL } from "node:url"
import type { CaseCheck } from "./call-view.js"
import * as CompiledCell from "./compiled-cell.js"
import { decoderOf, type Refusal, refuse } from "./manifest-file.js"
import * as Pack from "./pack.js"

/** One source a pack names: the path `pack.toml` states and the module's absolute path. */
export interface Named {
  readonly path: string
  readonly absolute: string
}

/** The sources the pack at `root` names, in its order; none where its manifest names none. */
export const namedBy = (root: string): Effect.Effect<ReadonlyArray<Named>, Refusal, FileSystem.FileSystem> =>
  Effect.gen(function*() {
    const fs = yield* FileSystem.FileSystem
    const file = path.join(root, Pack.FILE)
    const text = yield* fs.readFileString(file).pipe(Effect.mapError(() => refuse([root], `a pack holds ${Pack.FILE} at its root`)))
    const pack = yield* Effect.fromResult(Pack.parse(file, text))
    return (pack.cases?.sources ?? []).map((source) => ({ path: source, absolute: path.resolve(root, source) }))
  })

const decodeCell = decoderOf(CompiledCell.CompiledCell)

/** What the base reads of a source module's exports. */
export interface Exported {
  readonly default?: unknown
  readonly checks?: unknown
}

/** Whether `value` holds what it states as its own fields: a plain object, or a module read as one; no list, map or class. */
const isRecord = (value: unknown): value is Readonly<Record<string, unknown>> => {
  if (typeof value !== "object" || value === null) return false
  const prototype: unknown = Object.getPrototypeOf(value)
  return prototype === null || prototype === Object.prototype
}

const isCheck = (value: unknown): value is CaseCheck => typeof value === "function"

/** `cells` with the checks `stated`, a source's `checks` export, holds for their cases, or why it does not hold. */
const checked = (cells: ReadonlyArray<CompiledCell.CompiledCell>, stated: unknown): Result.Result<ReadonlyArray<CompiledCell.CompiledCell>, string> => {
  if (stated === undefined) return Result.succeed(cells)
  if (!isRecord(stated)) return Result.fail("its `checks` is no plain record of functions by case: write `export const checks: Checks = { \"<case>\": (call) => [] }`")
  const checks = new Map<string, CaseCheck>()
  const cases = [...new Set(cells.map((cell) => cell.case))]
  for (const [name, check] of Object.entries(stated)) {
    if (!cases.includes(name)) return Result.fail(`its \`checks\` names ${name}, which is no case of it: its cases are ${cases.join(", ")}`)
    if (!isCheck(check)) return Result.fail(`its check of ${name} is no function`)
    checks.set(name, check)
  }
  return Result.succeed(cells.map((cell) => {
    const check = checks.get(cell.case)
    return check === undefined ? cell : { ...cell, check }
  }))
}

/** The cells the source module `file` yields by its exports, each with its case's check, or why the source is refused. */
export const cellsOf = (file: string, { checks, default: value }: Exported): Result.Result<ReadonlyArray<CompiledCell.CompiledCell>, Refusal> => {
  if (!Array.isArray(value)) return Result.fail(refuse([file], "its default export is no array of compiled cells"))
  const cells: Array<CompiledCell.CompiledCell> = []
  const ids = new Set<string>()
  for (const [index, raw] of value.entries()) {
    const decoded = decodeCell(raw)
    if (Result.isFailure(decoded)) return Result.fail(refuse([file], `cell ${index}: ${decoded.failure}`))
    const cell = decoded.success
    const why = CompiledCell.meaningOf(cell)
    if (why !== undefined) return Result.fail(refuse([file], `cell ${cell.id}: ${why}`))
    if (ids.has(cell.id)) return Result.fail(refuse([file], `two cells state the id ${cell.id}`))
    ids.add(cell.id)
    cells.push(cell)
  }
  return Result.mapError(checked(cells, checks), (why) => refuse([file], why))
}

/** Why a module did not load, on one line. */
const reasonOf = (error: unknown): string => (error instanceof Error ? error.message.split("\n")[0]! : String(error))

/** The planes a cut case injects: its media beside its signalling where its document holds a stream, its signalling alone where it holds none. */
export const cutPlanesOf = (document: CompiledCell.CompiledCell["document"]): CompiledCell.CompiledCell["planes"] =>
  (document.media?.streams.length ?? 0) > 0 ? ["signalling", "media"] : undefined

/**
 * The cells of the cases a cut wrote under `dir` (`cases/<id>/<id>.v3.json`
 * and the files of its `resources/`, read as text), one per case in id order,
 * each playing its case under its id, stating the planes its document's
 * streams call for ({@link cutPlanesOf}) and claiming what `claimsOf` reads
 * of its document (nothing by default); a case whose document does not
 * decode refuses, naming it.
 */
export const ofCut = (
  dir: string,
  claimsOf: (document: CompiledCell.CompiledCell["document"]) => CompiledCell.CompiledCell["claims"] = () => ({})
): Effect.Effect<ReadonlyArray<CompiledCell.CompiledCell>, Refusal, FileSystem.FileSystem> =>
  Effect.gen(function*() {
    const fs = yield* FileSystem.FileSystem
    const unread = (file: string) => () => refuse([file], "does not read")
    const casesDir = path.join(dir, "cases")
    const ids = (yield* fs.readDirectory(casesDir).pipe(Effect.mapError(unread(casesDir)))).sort()
    const cells: Array<CompiledCell.CompiledCell> = []
    for (const id of ids) {
      const file = path.join(casesDir, id, `${id}.v3.json`)
      const text = yield* fs.readFileString(file).pipe(Effect.mapError(unread(file)))
      const document = yield* Effect.try({
        try: () => Pivot.decodePivotSync(JSON.parse(text)),
        catch: (error) => refuse([file], `is no pivot document: ${reasonOf(error)}`)
      })
      const resourcesDir = path.join(casesDir, id, "resources")
      const names = (yield* fs.exists(resourcesDir).pipe(Effect.orElseSucceed(() => false)))
        ? yield* fs.readDirectory(resourcesDir).pipe(Effect.mapError(unread(resourcesDir)))
        : []
      const resources: Record<string, string> = {}
      for (const name of names) {
        resources[`resources/${name}`] = yield* fs.readFileString(path.join(resourcesDir, name)).pipe(
          Effect.mapError(unread(path.join(resourcesDir, name)))
        )
      }
      const planes = cutPlanesOf(document)
      cells.push({ id, case: id, title: id, document, resources, claims: claimsOf(document), ...(planes === undefined ? {} : { planes }) })
    }
    return yield* Effect.fromResult(cellsOf(dir, { default: cells }))
  })

/** The cells the source module at `file` yields, or why it is refused. */
export const load = (file: string): Effect.Effect<ReadonlyArray<CompiledCell.CompiledCell>, Refusal> =>
  Effect.tryPromise({
    try: async () => (await import(pathToFileURL(file).href)) as Exported,
    catch: (error) => refuse([file], `does not load: ${reasonOf(error)}`)
  }).pipe(Effect.flatMap((exported) => Effect.fromResult(cellsOf(file, exported))))
