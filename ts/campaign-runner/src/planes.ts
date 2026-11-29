/**
 * The planes a cell exercised on its lane (`@sip/rig` `Planes`), reported on
 * every judged cell as one informative line of the rig's, `planes`: what its
 * case asks for as expected, what the lane exercised as seen. The runner
 * injects a case's signalling; it replays no media, so a case asking for
 * media runs its signalling alone and its line is not checkable, saying why:
 * its lane's target carries no media, or the rig sends none yet. The line
 * decides nothing: the cell neither fails nor goes unverified for it.
 */
import { Verification } from "@sip/contracts"
import { type LaneView, Planes } from "@sip/rig"

/** The name of the line. */
export const LINE = "planes"

/** Why a case's media is not exercised on a lane whose target carries none. */
export const NOT_EXERCISED = "media not exercised on this lane"

/** Why a case's media is not exercised on a lane whose target carries it. */
export const NOT_INJECTED = "media not injected: the rig replays no media yet"

/** The planes of `asked` the runner injects: every one but media. */
const injectedOf = (asked: ReadonlyArray<Planes.Plane>): ReadonlyArray<Planes.Plane> => asked.filter((plane) => plane !== "media")

/** The line of a cell asking for `asked` on `found`. */
export const lineOf = (asked: ReadonlyArray<Planes.Plane>, found: Pick<LaneView.View, "chain">): Verification.Verification => {
  const detail = { expected: Planes.textOf(asked), seen: Planes.textOf(injectedOf(asked)) }
  const line = { name: LINE, source: Verification.BASE_SOURCES.rig, informative: true, detail }
  if (!asked.includes("media")) return { ...line, answer: "pass" }
  return { ...line, answer: "not-checkable", message: found.chain.media ? NOT_INJECTED : NOT_EXERCISED }
}
