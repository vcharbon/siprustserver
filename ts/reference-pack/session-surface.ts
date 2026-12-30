/** What the reference pack adds to a session, as its code sees it. */
import type { CompiledCell } from "@sip/rig/compiled-cell"

export interface Shapes {
  /** A call that the caller cancels while it rings. It hears the ringing for `ringsMs` first, 300 ms by default. */
  callerCancels(ringsMs?: number): CompiledCell
}
