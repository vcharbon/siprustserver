/**
 * What a session keeps standing of a lane between two runs: the lane's system
 * and its batch process, in a scope of their own, stated beside the locks
 * (`@sip/corpus` `standing-lanes.ts`) so that another run can have the lane.
 * A run borrows both: their stop does nothing to them, and the end of the run
 * asks the gates.
 */
import { CELL_MEMORY_MAX, type Borrowed } from "@sip/campaign-runner/replay"
import { Connections } from "@sip/contracts"
import { LaneHosting, StandingLanes } from "@sip/corpus"
import type { BatchHost, CallState, GatesRead, SutHandle } from "@sip/corpus/replay/batch-protocol"
import * as Effect from "effect/Effect"
import * as Exit from "effect/Exit"
import * as Scope from "effect/Scope"

/** What a lane stands with. */
export interface Ask {
  /** Where its processes write. */
  readonly under: string
  /** Cells at once. */
  readonly cells: number
  readonly provisioned: unknown
  readonly variables: Readonly<Record<string, string>> | undefined
}

/** What a run borrows of a stand. */
export type Lent = Omit<Borrowed, "box">

/** What a run is told of the cells it placed on a stand, each by its run-spec. */
export interface Hears {
  /** The calls of the cell of `spec` are over. */
  readonly ended: (spec: string) => void
  /** How those calls stand from now on, while they go on. */
  readonly stands: (spec: string, state: CallState) => void
  /** That cell ended and did not pass. */
  readonly failed: (spec: string) => void
}

export interface Stand {
  /** Its batch process; a hangup of every cell cuts short the run that borrows it. */
  readonly host: BatchHost
  readonly sut: SutHandle | undefined
  /** Why the next run stands the lane again; undefined where it takes it as it is. */
  readonly renewal: () => string | undefined
  /** Lends it to a run of `cells` cells, which `hears` follows. */
  readonly lend: (cells: number, hears: Hears) => Lent
  /** Resolves once its processes ended. */
  readonly close: Effect.Effect<void>
}

/** The exit code of a cell that was told to hang up. */
const HUNG_UP = 5

/** What a cell reports of a lane that its batch process cannot use as it stands. */
const MISWIRED = "environment: lane wiring:"

/** `lane` stood as `ask` says, stated for `owner` with the locks a run on it takes. */
export const stood = Effect.fn("RunStand.stood")(function*(
  lane: string,
  ask: Ask,
  owner: StandingLanes.Owner & { readonly root: string; readonly locks: ReadonlyArray<string> }
) {
  const hosting = yield* LaneHosting.Service
  const stated = yield* Scope.make()
  const processes = yield* Scope.make()
  const close = Effect.andThen(Scope.close(processes, Exit.void), Scope.close(stated, Exit.void))
  return yield* Effect.gen(function*() {
    const host = yield* Effect.acquireRelease(
      hosting.standBatch(lane, { under: ask.under, memoryMax: CELL_MEMORY_MAX, cells: ask.cells, provisioned: ask.provisioned }),
      (one) => one?.kill ?? Effect.void
    ).pipe(Scope.provide(processes))
    if (host === undefined) return yield* new LaneHosting.LaneUnready({ lane, detail: "it has no batch process" })
    const sut = yield* Effect.acquireRelease(
      hosting.standSut(lane, ask.under, ask.variables),
      (one) => one?.stop ?? Effect.void
    ).pipe(Scope.provide(processes))
    const pid = sut?.pid?.()
    yield* StandingLanes.recorded(owner, [host.pid, pid].filter((one) => one !== undefined)).pipe(Scope.provide(stated))
    return standOf(host, sut, pid, close)
  }).pipe(Effect.onError(() => close))
})

const standOf = (host: BatchHost, sut: SutHandle | undefined, pid: number | undefined, close: Effect.Effect<void>): Stand => {
  let why: string | undefined
  /** Whether the run that borrows it was told to hang up: a call that settles from then on was cut short, and stays reported so. */
  let cutShort = false
  const managed = pid !== undefined
  /** What its process last said of its connections, and what of that is of the run that asked. */
  let connections: { readonly told: Connections.Told | undefined; readonly ofRun: Connections.Told | undefined } | undefined
  const renew = (reason: string) => void (why ??= reason)
  const renewal = () =>
    why ?? host.died() ?? sut?.died() ?? (sut?.pid?.() === pid ? undefined : "a step of an earlier case started its system again")

  const lend = (cells: number, hears: Hears): Lent => {
    let read: GatesRead | undefined
    let count = 0
    cutShort = false
    /** The cells whose calls ended while they still hold their keys for what may come late. */
    const windows = new Set<string>()
    const counted = (spec: string) => {
      let done = false
      return () => {
        if (done) return
        done = true
        count += 1
        hears.ended(spec)
        if (count === cells && windows.size > 0) void Effect.runFork(host.hangup([...windows]))
      }
    }
    const run: BatchHost["run"] = (spec, injector, onSettled, onCalls) =>
      Effect.suspend(() => {
        const over = counted(spec)
        const settled = () => {
          if (!cutShort) windows.add(spec)
          onSettled?.()
          over()
        }
        const stands = (state: CallState) => {
          onCalls?.(state)
          hears.stands(spec, state)
        }
        return Effect.map(host.run(spec, injector, settled, stands), (report) => {
          const settledBefore = windows.delete(spec)
          over()
          if (report.stderr.startsWith(MISWIRED) || report.stdout.startsWith(MISWIRED)) renew("its wiring did not hold in an earlier run")
          const exitCode = settledBefore && report.exitCode === HUNG_UP ? 0 : report.exitCode
          if (exitCode !== 0) hears.failed(spec)
          return { ...report, exitCode }
        })
      })
    const end = Effect.match(host.gates(), {
      onFailure: (reason) => {
        renew(reason)
        return reason
      },
      onSuccess: (gates) => {
        read = gates
        const told = gates.connections
        connections = { told: told ?? connections?.told, ofRun: told === undefined ? undefined : Connections.since(told, connections?.told) }
        const dirty = gates.dirty ?? undefined
        if (dirty !== undefined && managed) renew(`an earlier run left it dirty: ${dirty}`)
        return dirty
      }
    })
    const lentHost: BatchHost = {
      ...host,
      run,
      end,
      kill: Effect.void,
      contexts: () => read?.contexts ?? undefined,
      endGates: () => read?.gates ?? [],
      connections: () => (read === undefined ? undefined : connections?.ofRun),
      judged: () => read !== undefined
    }
    const lentSut = sut === undefined ? undefined : { ...sut, stop: Effect.void }
    return { host: () => Effect.succeed(lentHost), sut: () => Effect.succeed(lentSut) }
  }
  const hangup: BatchHost["hangup"] = (specs) =>
    Effect.suspend(() => {
      if (specs === undefined) cutShort = true
      return host.hangup(specs)
    })
  return { host: { ...host, hangup }, sut, renewal, lend, close }
}

export * as RunStand from "./run-stand.ts"
