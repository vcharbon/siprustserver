/**
 * Sessions of an agent over the pack's reference lane, each a process of its
 * own as the site opens it, on free addresses under a directory the test owns.
 */
import { NodeServices } from "@effect/platform-node"
import { type OpenOptions, SessionClient } from "@sip/session"
import * as Effect from "effect/Effect"
import type * as FileSystem from "effect/FileSystem"
import type * as Scope from "effect/Scope"
import type * as ChildProcessSpawner from "effect/unstable/process/ChildProcessSpawner"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { manifestOf } from "@sip/siprig/base-campaign"
import { sessionModulesOf } from "@sip/siprig/base-session-modules"
import { CHECKOUT, PACK, REPLAY, RUNNER } from "./base-route.ts"
import { hostedWorkspace, writtenUnder } from "./hosted-workspace.ts"

type Services = FileSystem.FileSystem | ChildProcessSpawner.ChildProcessSpawner | Scope.Scope

export interface Place {
  /** What the sessions stand under. */
  readonly root: string
  readonly workspace: string
  /** The file of the reference lane. */
  readonly lane: string
  /** The locks and the lanes that stand. */
  readonly locks: string
  /** The packets the lane's system saw. */
  readonly capture: string
}

/** Runs `test` over a workspace of its own whose reference lane ends with `tail`'s tables, its lines replaced by `edited`; every session left there is ended, and what it left. */
export const onReference = <A, E>(
  test: (place: Place) => Effect.Effect<A, E, Services>,
  edited: (lane: string) => string = (lane) => lane
): Promise<A> =>
  Effect.gen(function*() {
    const root = yield* Effect.acquireRelease(
      Effect.sync(() => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "session-runs-")))),
      (dir) =>
        Effect.gen(function*() {
          for (const { id } of yield* SessionClient.running(dir)) yield* Effect.ignore(SessionClient.stop(dir, id, id))
          fs.rmSync(dir, { recursive: true, force: true })
        }).pipe(Effect.orDie)
    )
    const written = writtenUnder(root, "sut")
    const workspace = yield* Effect.promise(() => hostedWorkspace(PACK, path.join(root, "workspace"), written))
    const lane = path.join(workspace, "lanes", "reference.toml")
    fs.writeFileSync(lane, edited(fs.readFileSync(lane, "utf8").replace(/delay_s = \d+/, "delay_s = 1")))
    fs.copyFileSync(path.join(import.meta.dirname, "fixtures", "session-cases.ts"), path.join(workspace, "cases.ts"))
    fs.writeFileSync(path.join(workspace, "rig.toml"), "")
    const locks = path.join(root, "locks")
    Object.assign(process.env, {
      SIPRIG_PACK: PACK,
      SIPRIG_WORKSPACE: workspace,
      SIPRIG_LOCKS: locks,
      REPLAY_BIN: REPLAY,
      B2BUA_RUNNER_BIN: RUNNER,
      PIVOT_SCHEMA_BIN: process.env["PIVOT_SCHEMA_BIN"] ?? path.join(CHECKOUT, "target/release/pivot-schema")
    })
    return yield* test({ root, workspace, lane, locks, capture: written.capture })
  }).pipe(Effect.scoped, Effect.provide(NodeServices.layer), Effect.runPromise)

/** A session at `place` as the base's site over the pack opens it. */
export const opened = ({ root, workspace }: Place, options: Partial<OpenOptions> = {}) =>
  Effect.flatMap(Effect.orDie(manifestOf(PACK)), (manifest) =>
    SessionClient.open(root, { workspace, modules: sessionModulesOf({ dir: PACK, manifest }), ...options }))

/** Brings the cases of `fixtures/session-cases.ts` into a session. */
export const CASES = `import { answered, busy, dialling, held, silent, thereAndBack, three, wrong } from "./cases.ts"\n`

/** The answer of session `id` to `code`, waited for as long as it takes. */
export const asked = (place: Place, id: string, code: string, wait = 50) => SessionClient.evaluate(place.root, id, code, { wait, answers: "2 minutes" })

/** What session `id` prints of `code`; any other answer than `Done` fails with the whole of it. */
export const done = (place: Place, id: string, code: string) =>
  Effect.flatMap(asked(place, id, code), (answer) =>
    answer._tag === "Done" ? Effect.succeed(answer.printed) : Effect.die(new Error(JSON.stringify(answer, null, 2))))

/** What the call `run` of session `id` printed, once it is done, each ask waiting as long as one may. */
const printedBy = (place: Place, id: string, run: string): Effect.Effect<string, unknown, Services> =>
  Effect.flatMap(
    asked(place, id, `{ const over = yield* wait("${run}"); if (over._tag === "Done") print(output("${run}")); else if (over._tag !== "Running") throw new Error(JSON.stringify(over)) }`),
    (answer) =>
      answer._tag !== "Done"
        ? Effect.die(new Error(JSON.stringify(answer, null, 2)))
        : answer.printed === ""
        ? printedBy(place, id, run)
        : Effect.succeed(answer.printed)
  )

/** The `value` of an expression after `code`, a value JSON holds, waited for past the answer of an ask that goes on. */
export const valued = (place: Place, id: string, code: string, value: string) =>
  Effect.gen(function*() {
    const answer = yield* asked(place, id, `${code}\nprint(JSON.stringify(${value}))`)
    if (answer._tag !== "Done" && answer._tag !== "Running") return yield* Effect.die(new Error(JSON.stringify(answer, null, 2)))
    const printed = answer._tag === "Done" ? answer.printed : yield* printedBy(place, id, answer.id)
    return JSON.parse(printed.trim().split("\n").at(-1)!)
  })

/** Whether the process `pid` is there; one its parent has not reaped is. */
export const isThere = (pid: number): boolean => fs.existsSync(`/proc/${pid}`)

/** Resolves once `holds` does, with no deadline but the test's. */
export const until = (holds: () => boolean): Effect.Effect<void> =>
  Effect.gen(function*() {
    while (!holds()) yield* Effect.sleep("20 millis")
  })

/** What stands of the lanes: whose, and the pids of the batch process and of the system. */
export const standing = ({ locks }: Place): ReadonlyArray<{ readonly session: string; readonly batch: number; readonly system: number }> => {
  const dir = path.join(locks, "standing")
  const files = fs.existsSync(dir) ? fs.readdirSync(dir).filter((name) => name.endsWith(".json")) : []
  return files.map((name) => {
    const { processes, session } = JSON.parse(fs.readFileSync(path.join(dir, name), "utf8"))
    return { session, batch: processes[0].pid, system: processes[1].pid }
  })
}
