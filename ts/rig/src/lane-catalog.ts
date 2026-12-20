/**
 * The LANE CATALOG: every lane a deployment drives, read from files. Each lane
 * is a `lane.v1` file (`lanes/<id>.toml`) naming its parts
 * (`targets/<kind>/<name>.toml`), loaded by {@link Lanes.load} over the rig
 * path of the pack, then the root the files are under. Each lane becomes its
 * view (`lane-view.ts`), then the lane the pack drives, through the pack's
 * {@link Reading} of the parts it names. The reading names the simulated
 * lane built in: its file is optional. A file of another id on the simulated
 * clock declares a simulated lane of the pack's (`lane-view.ts` `declaredOf`),
 * which the reading reads as it reads the built-in one.
 *
 * A lane whose files the base or the view refuses is held out, the built-in one
 * too, and no other ({@link Catalog.unloaded}); one the pack's reading refuses
 * refuses the whole catalog.
 * One setup serves a job, so the lanes of one job are of one group: they name
 * one file of each part kind the rig path declares shared, or all none.
 */
import * as Effect from "effect/Effect"
import type * as FileSystem from "effect/FileSystem"
import * as Result from "effect/Result"
import * as path from "node:path"
import * as Lane from "./lane.js"
import { declaredOf, type Hosted, hostedOf, type Simulated, simulatedBuiltIn, simulatedOf, type Timers, type View } from "./lane-view.js"
import * as Lanes from "./lanes.js"
import type { Refusal } from "./manifest-file.js"
import { TARGETS_DIR } from "./part.js"
import * as RigPath from "./rig-path.js"

/** Where the catalog reads its files: a root, its `lanes/` and its `targets/`. */
export interface Dirs {
  readonly root: string
  readonly lanes: string
  readonly targets: string
}

/** The directories under `root`. */
export const dirsUnder = (root: string): Dirs => ({ root, lanes: path.join(root, Lane.LANES_DIR), targets: path.join(root, TARGETS_DIR) })

/** The environment a part's `${VAR}` references are read from (`expand.ts`). */
export type Env = Readonly<Record<string, string | undefined>>

/** How a pack reads its lanes: the simulated lane `F` and each hosted lane `R` it drives, from its view and the parts it names, or why not (`E`). */
export interface Reading<F extends Simulated, R extends Hosted, E> {
  /** The pack's directory, the first root of the rig path. */
  readonly pack: string
  /** The built-in simulated lane's id. */
  readonly simulatedId: string
  /** Its in-process SUT's timers. */
  readonly simulatedTimers: Timers
  /**
   * The lines its lanes answer in process beside the call (its replay's
   * gates) that a lane may state it does not make: those its replay neither
   * runs nor charges a failure to on such a lane. None where absent.
   */
  readonly inProcess?: ReadonlyArray<string>
  /** A simulated lane the pack drives, from its view: the built-in one, run on {@link simulatedBuiltIn} where no file states it, and each it declares. */
  readonly simulated: (lane: Simulated, env: Env) => Effect.Effect<F, E>
  /** A hosted lane the pack drives, from its view. */
  readonly hosted: (lane: Hosted, env: Env) => Effect.Effect<R, E>
}

/**
 * Every lane, the built-in simulated one first, then by each file's `order` and id, the rig path they
 * were loaded over, and the lanes held out for a fault of their own files
 * ({@link Lanes.Unloaded}), each refused where a run asks for it.
 */
export interface Catalog<L extends View = View> {
  readonly dirs: Dirs
  readonly rig: RigPath.RigPath
  readonly lanes: ReadonlyArray<L>
  readonly unloaded: ReadonlyArray<Lanes.Unloaded>
}

/** The refusal of the lane `id` names among those `catalog` holds out, `undefined` where it holds out none of that id. */
export const unloadedRefusal = (catalog: Catalog, id: string): string | undefined =>
  catalog.unloaded.find((lane) => lane.id === id)?.refusal.message

/** The lane ids of `catalog`, in its order. */
export const ids = (catalog: Catalog): ReadonlyArray<string> => catalog.lanes.map((lane) => lane.id)

/** The lane `id` names in `catalog`. */
export const find = <L extends View>(catalog: Catalog<L>, id: string): L | undefined => catalog.lanes.find((lane) => lane.id === id)

/** The hosted lane `id` names in `catalog`. */
export const hosted = <L extends View>(catalog: Catalog<L>, id: string): Extract<L, { readonly kind: "hosted" }> | undefined => {
  const lane = find(catalog, id)
  return lane?.kind === "hosted" ? (lane as Extract<L, { readonly kind: "hosted" }>) : undefined
}

/** The catalog the files under `dirs` state as `reading` reads them, a part's variables read from `stated`, else the process's. */
export const load = <F extends Simulated, R extends Hosted, E>(
  reading: Reading<F, R, E>,
  dirs: Dirs,
  stated?: Env
): Effect.Effect<Catalog<F | R>, Refusal | E, FileSystem.FileSystem> =>
  Effect.gen(function*() {
    const env = stated ?? (yield* Effect.sync(() => ({ ...process.env })))
    const rig = yield* RigPath.load({ pack: reading.pack, workspace: dirs.root })
    let simulated: F | undefined
    const rest: Array<F | R> = []
    const root = yield* Lanes.load(rig, dirs.root, env, reading.inProcess)
    const unloaded = [...root.unloaded]
    const viewed = <V>(lane: Lanes.Loaded, view: Result.Result<V, Refusal>): ReadonlyArray<V> => {
      if (Result.isSuccess(view)) return [view.success]
      unloaded.push({ id: lane.id, file: lane.file, refusal: view.failure })
      return []
    }
    for (const lane of root.lanes) {
      if (lane.id === reading.simulatedId) {
        for (const view of viewed(lane, simulatedOf(lane, reading.simulatedTimers))) simulated = yield* reading.simulated(view, env)
      } else if (lane.lane.clock === "simulated") {
        for (const view of viewed(lane, declaredOf(lane))) rest.push(yield* reading.simulated(view, env))
      } else {
        for (const view of viewed(lane, hostedOf(lane, reading.simulatedId))) rest.push(yield* reading.hosted(view, env))
      }
    }
    if (simulated === undefined && !unloaded.some((lane) => lane.id === reading.simulatedId)) {
      simulated = yield* reading.simulated(simulatedBuiltIn(reading.simulatedId, reading.simulatedTimers), env)
    }
    return { dirs, rig, lanes: simulated === undefined ? rest : [simulated, ...rest], unloaded }
  })

/** `lanes` of `catalog` where they are of one group, else why not: the first shared kind they name apart, and what each names. */
export const shared = <L extends View>(catalog: Catalog, lanes: ReadonlyArray<L>): Result.Result<ReadonlyArray<L>, string> =>
  Result.mapBoth(Lanes.sharedOf(catalog.rig, lanes.map((lane) => lane.loaded)), {
    onFailure: (refusal) => refusal.reason,
    onSuccess: () => lanes
  })

/** The group a lane of `catalog` runs in: the part it names of each shared kind (`store one, no broker`). */
export const groupOf = (catalog: Catalog, lane: View): string =>
  Lanes.sharedNamesOf(catalog.rig, lane.loaded).map(([kind, name]) => (name === undefined ? `no ${kind}` : `${kind} ${name}`)).join(", ")

/** `lanes` of `catalog` by their group, each group and its lanes in the order first met. */
export const groupsOf = <L extends View>(catalog: Catalog, lanes: ReadonlyArray<L>): ReadonlyArray<ReadonlyArray<L>> => {
  const groups = new Map<string, Array<L>>()
  for (const lane of lanes) {
    const key = groupOf(catalog, lane)
    groups.set(key, [...(groups.get(key) ?? []), lane])
  }
  return [...groups.values()]
}

/** The groups of ids `groups` as a line: `a alone, or b + c`. */
export const groupsLine = (groups: ReadonlyArray<ReadonlyArray<string>>): string =>
  groups.map((ids) => (ids.length === 1 ? `${ids[0]} alone` : ids.join(" + "))).join(", or ")
