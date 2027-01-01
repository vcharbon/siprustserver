/** The part that names the base's runner, and what a lane without it is: one whose system routes each call itself. */
import type { LaneView } from "@sip/rig"

/** The part kind a hosted lane of the base names its runner's addresses in. */
export const RUNNER_PART = "b2bua-runner"

/**
 * Whether the system of `found` routes each call by its own configuration, so
 * that no dial is pinned: a standing lane binding its called endpoints at
 * fixed addresses and naming no `b2bua-runner` part. Its system is not the
 * base's runner, which routes on the pin, started by hand included.
 */
export const routesItself = (found: LaneView.Hosted): boolean =>
  found.sip.lifecycle === "standing" && found.sip.called.kind === "fixed" && !found.loaded.parts.has(RUNNER_PART)
