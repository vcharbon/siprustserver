/**
 * The shapes of case a lane may leave out (`@sip/rig` `LaneDifferences.SHAPES`),
 * each read off the case's pivot document, and why a lane leaves a cell out:
 *
 * - `invite-resent-after-challenge`: a leg the document scripts sends a
 *   dialog-creating INVITE after it took a 401 or a 407 to an INVITE (RFC 3261
 *   §22.2, §8.1.3.5): the caller sends its request again, its credentials
 *   added, on the leg's Call-ID.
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

/** Whether a leg of `document` sends a dialog-creating INVITE after it took a challenge to an INVITE. */
const resentAfterChallenge = (document: Document): boolean => {
  const challenged = new Set<string>()
  for (const step of document.flow.flatMap(Flow.flowNodeSteps)) {
    const status = Flow.inviteStatus(step)
    if (step.op === "expect" && status !== undefined && CHALLENGES.has(status)) challenged.add(step.leg)
    if (step.op === "send" && Flow.opensDialog(step) && challenged.has(step.leg)) return true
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
