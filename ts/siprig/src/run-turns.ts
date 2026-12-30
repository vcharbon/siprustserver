/** Whether calls of a run go one after another though the lane takes several: it tells its calls apart by the number dialled, and a number is one call's at a time. */
import { Flow, type Pivot } from "@sip/contracts"

/** The user of the SIP URI `uri`. */
const userOf = (uri: string): string | undefined => /sips?:([^@;>]+)@/.exec(uri)?.[1]

/** The number the first INVITE of `document`'s caller dials; undefined where the run writes it. */
export const dialledIn = ({ flow }: Pick<Pivot.PivotV3, "flow">): string | undefined => {
  const invite = flow.flatMap(Flow.flowNodeSteps).find((step) => step.op === "send" && Flow.stepMethod(step) === "INVITE")
  const { ruri, to } = invite?.msg ?? {}
  const stated = ruri ?? to
  return typeof stated === "object" && "frozen" in stated ? userOf(stated.frozen) : undefined
}

/** What a run of cells dialling `numbers` on a lane whose calls `strategy` tells apart notes where two of them dial one; undefined where none does. */
export const inTurnOf = (strategy: string | undefined, numbers: ReadonlyArray<string | undefined>): string | undefined => {
  if (strategy !== "ruri-user" && strategy !== "to-user") return undefined
  const shared = numbers.find((number, at) => number !== undefined && numbers.indexOf(number) !== at)
  return shared === undefined
    ? undefined
    : `the calls to ${shared} go one after another: the lane tells its calls apart by the number dialled, so give each its own to have them up together`
}

export * as RunTurns from "./run-turns.ts"
