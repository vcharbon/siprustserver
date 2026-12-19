/**
 * The shapes of case a lane may leave out (`@sip/rig` `LaneDifferences.SHAPES`),
 * each read off the case's pivot document, and why a lane leaves a cell out:
 *
 * - `invite-resent-after-challenge`: a leg the document scripts sends a
 *   dialog-creating INVITE after it took a 401 or a 407 to its dialog-creating
 *   INVITE (RFC 3261 §22.2, §8.1.3.5), on one path of the document, each
 *   branch of an alternative read apart: the caller sends its request again,
 *   its credentials added, on the leg's Call-ID.
 *
 * A cell a lane leaves out is skipped `excluded: …`, naming the shape, the
 * lane and the lane's reason; it is never replayed there.
 */
import { Flow } from "@sip/contracts"
import * as LaneDifferences from "@sip/rig/lane-differences"
import * as Results from "@sip/store/campaign-results"

/** What a shape reads of a pivot document: its flow. */
export interface Document {
  readonly flow: ReadonlyArray<Flow.FlowNode>
}

/** The statuses that challenge a request for credentials (RFC 3261 §21.4.2, §21.4.8). */
const CHALLENGES: ReadonlySet<number> = new Set([401, 407])

/**
 * What one path of a document has done, per leg: whether the INVITE the leg
 * sent last creates a dialog, and the legs a challenge to such an INVITE
 * reached.
 */
interface Walked {
  readonly opening: ReadonlyMap<string, boolean>
  readonly challenged: ReadonlySet<string>
}

const keyOf = (walked: Walked): string =>
  JSON.stringify([[...walked.opening].sort(), [...walked.challenged].sort()])

/** `walked` after `step`, or "resent" where the step is the shape's INVITE. */
const stepOf = (walked: Walked, step: Flow.Step): Walked | "resent" => {
  if (step.op === "send" && Flow.isRequest(step, "INVITE")) {
    const opens = Flow.opensDialog(step)
    if (opens && walked.challenged.has(step.leg)) return "resent"
    return { ...walked, opening: new Map([...walked.opening, [step.leg, opens]]) }
  }
  const status = Flow.inviteStatus(step)
  if (step.op === "expect" && status !== undefined && CHALLENGES.has(status) && walked.opening.get(step.leg) === true) {
    return { ...walked, challenged: new Set([...walked.challenged, step.leg]) }
  }
  return walked
}

/** The paths `steps` lead `paths` to, or "resent" where one of them holds the shape. */
const stepsOf = (paths: ReadonlyArray<Walked>, steps: ReadonlyArray<Flow.Step>): ReadonlyArray<Walked> | "resent" => {
  let now = paths
  for (const step of steps) {
    const next: Array<Walked> = []
    for (const walked of now) {
      const after = stepOf(walked, step)
      if (after === "resent") return "resent"
      next.push(after)
    }
    now = next
  }
  return now
}

/**
 * Whether a leg of `document` sends a dialog-creating INVITE after it took a
 * challenge to its dialog-creating INVITE, on one path of the document: each
 * branch of an alternative is a path of its own.
 */
const resentAfterChallenge = (document: Document): boolean => {
  let paths: ReadonlyArray<Walked> = [{ opening: new Map(), challenged: new Set() }]
  for (const node of document.flow) {
    const branches = Flow.isAltNode(node) ? node.branches.map((branch) => branch.steps) : [Flow.flowNodeSteps(node)]
    const next = new Map<string, Walked>()
    for (const steps of branches) {
      const after = stepsOf(paths, steps)
      if (after === "resent") return true
      for (const walked of after) next.set(keyOf(walked), walked)
    }
    paths = [...next.values()]
  }
  return false
}

/** Each shape's reading of a document. */
const READINGS: Readonly<Record<LaneDifferences.Shape, (document: Document) => boolean>> = {
  "invite-resent-after-challenge": resentAfterChallenge
}

/** The shapes `document` has, in the order the base lists them. */
export const shapesOf = (document: Document): ReadonlyArray<LaneDifferences.Shape> =>
  LaneDifferences.SHAPES.filter((shape) => READINGS[shape](document))

/** Why `lane` leaves out a cell of `shapes` (`excluded: …`), or undefined where it leaves out none of them. */
export const leftOutOf = (
  lane: { readonly id: string; readonly differences?: LaneDifferences.Differences },
  shapes: ReadonlyArray<LaneDifferences.Shape>
): string | undefined => {
  const left = lane.differences?.leavesOut.find((one) => shapes.includes(one.shape))
  return left === undefined ? undefined : `${Results.EXCLUDED}: ${left.shape} on ${lane.id}: ${left.reason}`
}
