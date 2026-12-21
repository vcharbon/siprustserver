/** Every media case, for a system as `system` describes it: one call each, on a number of its own. */
import type { CompiledCell } from "@sip/rig"
import { digitCases } from "./digits.ts"
import { earlyCases } from "./early.ts"
import type { System } from "./kit.ts"
import { moveCases } from "./moves.ts"
import { pathCases } from "./paths.ts"
import { sourceCases } from "./sources.ts"
import { strangerCases } from "./strangers.ts"

export const mediaMatrix = (system: System): ReadonlyArray<CompiledCell.CompiledCell> =>
  [sourceCases, moveCases, digitCases, earlyCases, strangerCases, pathCases].flatMap((cases) => cases(system))
