/** Whether calls of a run go one after another though the lane takes several: it tells its calls apart by the number dialled, and a number is one call's at a time. */
import { Flow, type Pivot } from "@sip/contracts"

type Document = Pick<Pivot.PivotV3, "flow">

/** What a cell dials; the cells of one case that runs several times share its document. */
export interface Dial {
  /** The number, where the case states it. */
  readonly number: string | undefined
  readonly document: Document
}

/** The user of the SIP URI `uri`. */
const userOf = (uri: string): string | undefined => /sips?:([^@;>]+)@/.exec(uri)?.[1]

/** The dial of `document`: the number its caller's first INVITE states. */
export const dialOf = (document: Document): Dial => {
  const invite = document.flow.flatMap(Flow.flowNodeSteps).find((step) => step.op === "send" && Flow.stepMethod(step) === "INVITE")
  const { ruri, to } = invite?.msg ?? {}
  const stated = ruri ?? to
  return { document, number: typeof stated === "object" && "frozen" in stated ? userOf(stated.frozen) : undefined }
}

/** Whether a lane of the correlation `strategy` tells its calls apart by the number dialled. */
export const isByNumber = (strategy: string | undefined): boolean => strategy === "ruri-user" || strategy === "to-user"

/** What a run of `dials`, `concurrency` at once, notes on a lane that tells its calls apart by the number, where two of them dial one; undefined where none does, or where its calls go one by one anyway. */
export const inTurnOf = (concurrency: number, dials: ReadonlyArray<Dial>): string | undefined => {
  if (concurrency === 1) return undefined
  const dialled = dials.filter(({ number }) => number !== undefined)
  const shared = dialled.map((one, at) => ({ ...one, others: dialled.filter((other, where) => where !== at && other.number === one.number) }))
  const ofCases = shared.find(({ document, others }) => others.some((other) => other.document !== document))
  if (ofCases !== undefined) {
    return `the calls to ${ofCases.number} go one after another: the lane tells its calls apart by the number dialled, so give each case its own to have them up together`
  }
  const ofOne = shared.find(({ others }) => others.length > 0)
  return ofOne === undefined
    ? undefined
    : `the ${ofOne.others.length + 1} calls of one case go one after another: the lane tells its calls apart by the number dialled. To have several up together, run cases that dial a number each`
}

export * as RunTurns from "./run-turns.ts"
