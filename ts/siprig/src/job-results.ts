/** What a campaign job came to, read from the store and the bundles as the results of a run (`run-results.ts`). */
import type { Status } from "@sip/campaign-runner/cell"
import { checkOf, type Lane, outcomeOf, type Result } from "@sip/store/campaign-results"
import { Verification } from "@sip/contracts"
import * as Effect from "effect/Effect"
import * as path from "node:path"
import { isStopped, LaneRun, readOf } from "./run-results.ts"

/** The lines of a stored case that no check wrote: what the collectors and the lane answered. */
const answeredOf = ({ verifications }: Result): ReadonlyArray<Verification.Verification> =>
  verifications.filter((line) => Verification.decides(line) && checkOf(line) === undefined)

const caseOf = (lane: Lane) => (stored: Result) => {
  const message = stored.errorDetail ?? stored.skipped ?? ""
  const status: Status = outcomeOf(stored)
  const bundle = stored.cell === null ? undefined : path.join(lane.bundlePath, stored.cell)
  const result = {
    status,
    message,
    checks: stored.checks,
    collected: answeredOf(stored),
    cell: {},
    ...(stored.skipped === null ? {} : { skipped: stored.skipped }),
    ...(bundle === undefined ? {} : { bundle })
  }
  return readOf(lane.lane, stored.cell ?? stored.caseId, status === "error" && isStopped(message) ? "stopped" : status, result, stored.verifications, bundle ?? lane.bundlePath, {
    within: undefined,
    unanswered: () => "not checked"
  })
}

/** The lane `lane` of a campaign's run as a run's result, its own reason where it drove no case as a note. */
export const laneRunOf = (lane: Lane) =>
  Effect.map(Effect.forEach(lane.results, caseOf(lane), { concurrency: 8 }), (cases) =>
    new LaneRun(lane.lane, undefined, cases, undefined, lane.detail === null ? [] : [lane.detail]))

export * as JobResults from "./job-results.ts"
