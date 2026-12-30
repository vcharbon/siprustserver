/**
 * A lane taken for one use of it (`lane-batch.ts` `Request.hold`): its lock
 * (`session.ts`), then, on a real clock, the run stated to the others on the
 * box (`beside.ts`) and the box's CPU pressure measured (`pressure.ts`), all
 * for the caller's scope. What the use is told at its end is informative
 * lines: they decide nothing, and a red cell repeats them. A lane on a
 * simulated clock measures no wall time: it takes nothing and is told nothing.
 */
import { Verification } from "@sip/contracts"
import * as Effect from "effect/Effect"
import { LaneHosting } from "./deployment/index.js"
import * as Beside from "./beside.js"
import type * as Locks from "./locks.js"
import type { Options } from "./options.js"
import * as Pressure from "./pressure.js"
import * as Session from "./session.js"

/** The line naming the runs beside this one. */
export const RUNS_BESIDE = "runs-beside"

/** The line giving the box's CPU pressure where it was high. */
export const CPU_PRESSURE = "cpu-pressure"

const line = (name: string, message: string): Verification.Verification => ({
  name,
  source: Verification.BASE_SOURCES.rig,
  answer: "pass",
  message,
  informative: true
})

/** Whether `one` says what the box was like, not what the system did. */
export const isOfBox = (one: Pick<Verification.Verification, "name" | "source">): boolean =>
  one.source === Verification.BASE_SOURCES.rig && (one.name === RUNS_BESIDE || one.name === CPU_PRESSURE)

/** What `lines`, those of a box, say in one text; `undefined` where there is none. */
export const said = (lines: ReadonlyArray<Pick<Verification.Verification, "message">>): string | undefined =>
  lines.length === 0 ? undefined : lines.map((one) => one.message).join("; ")

/** The lane `options` name taken for the caller's scope, `what` naming the run; answers how to read what the box was like since. */
export const taken = (options: Pick<Options, "lane" | "patience">, what: string, watch?: Locks.Watch) =>
  Effect.gen(function*() {
    yield* Session.forLane(options, what, watch)
    const lane = yield* Effect.flatMap(LaneHosting.Service, (hosting) => hosting.lane(options.lane))
    if (lane.clock !== "real") return Effect.succeed<ReadonlyArray<Verification.Verification>>([])
    const beside = yield* Beside.stated(what, options.lane)
    const pressure = yield* Pressure.measured
    return Effect.map(Effect.all([beside, pressure]), ([runs, cpu]): ReadonlyArray<Verification.Verification> => [
      ...(runs.length === 0 ? [] : [line(RUNS_BESIDE, `ran at the same time: ${runs.join("; ")}`)]),
      ...(cpu === undefined ? [] : [line(CPU_PRESSURE, cpu)])
    ])
  })
