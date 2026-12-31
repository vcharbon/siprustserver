/**
 * The media cases, one call each on a number of its own: sources and numberings that change, a port
 * that moves, a hold, digits, early media, strangers, lossy and translated paths.
 */
import type { Case } from "@sip/basic-case"
import { digitCases } from "./digits.ts"
import { earlyCases } from "./early.ts"
import type { System } from "./kit.ts"
import { moveCases } from "./moves.ts"
import { pathCases } from "./paths.ts"
import { sourceCases } from "./sources.ts"
import { strangerCases } from "./strangers.ts"

/** Every media case for `system`. */
export const mediaMatrix = (system: System): ReadonlyArray<Case> =>
  [sourceCases, moveCases, digitCases, earlyCases, strangerCases, pathCases].flatMap((cases) => cases(system))
