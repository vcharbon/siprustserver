/**
 * A lane as drawn calls need it: whether its file says how they run there
 * (`@sip/rig` `LaneFuzz`), and the lane held with its system up. A run of
 * cases stands a batch process beside the system, which may bind the called
 * address: the generator binds it here, so only the system stands. On a
 * simulated lane nothing stands: the program that places the calls hosts it.
 */
import { LaneHosting, LaneUse, type Locks, type StandingLanes } from "@sip/corpus"
import { LaneFuzz, type LaneView } from "@sip/rig"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as Result from "effect/Result"

/** A lane on the real clock, whose system the generator calls. */
export interface Called {
  readonly placedBy: "generator"
  readonly lane: LaneView.Hosted
  readonly fuzz: LaneFuzz.ByAddress
}

/** A simulated lane, whose system the program that places the calls hosts. */
export interface InProcess {
  readonly placedBy: "program"
  readonly lane: LaneView.Simulated
  readonly fuzz: LaneFuzz.ByProgram
}

/** A lane that drawn calls run on. */
export type Fuzzed = Called | InProcess

/** Why no drawn call runs on a lane, and what to do. */
export interface Refused {
  readonly detail: string
  readonly next: string
}

const inProcessOf = (lane: LaneView.Simulated): Result.Result<Fuzzed, Refused> =>
  lane.fuzz !== undefined ? Result.succeed({ placedBy: "program", lane, fuzz: lane.fuzz }) : Result.fail({
    detail: `the lane ${lane.id} has no address to call, and does not name the program that places drawn calls on it`,
    next: `Add the table [fuzz] to ${lane.file ?? `lanes/${lane.id}.toml`}: generator = "<command>", a program on the PATH or an absolute path, which hosts the lane's system ` +
      `and places the calls (docs/testing/callfuzz.md). Or name a lane on the real clock.`
  })

/** `lane` with how drawn calls run on it, or why none does. */
export const fuzzedOf = (lane: LaneView.View): Result.Result<Fuzzed, Refused> => {
  if (lane.kind === "simulated") return inProcessOf(lane)
  const { file, fuzz } = lane
  return fuzz !== undefined ? Result.succeed({ placedBy: "generator", lane, fuzz }) : Result.fail({
    detail: `the lane ${lane.id} does not say where its system sends the generator's calls`,
    next: `Add the table [fuzz] to ${file}: called = "<ip:port>", the address the system sends them to, where the lane's called end states none, and match = "${LaneFuzz.MATCHES.join(`" or "`)}", ` +
      `what tells the calls apart there. The generator calls from the port before and takes a transferred call on the port after; ` +
      `a system that tells its peers by the address a request comes from takes caller = "<ip:port>" and transfer = "<ip:port>" too. A system that is not the reference one takes black_box = true too.`
  })
}

/** `lane` held for the caller's scope as a run holds it, `by` named to the others, its system up and logging under `under`; answers its system and how to read what the box was like. */
export const held = Effect.fn("FuzzLane.held")(function*(
  lane: LaneView.View,
  by: string,
  under: string,
  patience: Locks.Patience,
  watch?: Locks.Watch,
  mine?: StandingLanes.Owner
) {
  const box = yield* LaneUse.taken({ lane: lane.id, patience }, by, watch, mine)
  yield* (yield* FileSystem.FileSystem).makeDirectory(under, { recursive: true })
  const hosting = yield* LaneHosting.Service
  const refused = yield* hosting.preflight(lane.id)
  if (refused !== null) return yield* new LaneHosting.LaneUnready({ lane: lane.id, detail: refused })
  const system = yield* Effect.acquireRelease(hosting.standSut(lane.id, under, undefined), (one) => one?.stop ?? Effect.void)
  return { box, system }
})

export * as FuzzLane from "./fuzz-lane.ts"
