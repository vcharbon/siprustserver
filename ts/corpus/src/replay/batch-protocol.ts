/**
 * The BATCH PROTOCOL: how a replay talks to a lane whose cells run inside one
 * long-lived interpreter process per batch, and to the SUT that batch drives.
 *
 * A cell reaches the batch process through the interpreter seam the driver
 * already runs a cell through (`ReplayCli.run`): its run-spec's path goes in,
 * the cell's report comes back, in the `replay <run-spec>` exit vocabulary, so
 * a cell the batch ran reads exactly as one the driver exec'd. Ending the
 * batch resolves on the batch's own cleanup gate: what the SUT still held once
 * every cell ended, and the call contexts it read before the first cell and
 * after the last. The same gate is read between two runs of cells with `gates`,
 * and `hangup` ends the calls of running cells.
 *
 * The deployment stands both (`LaneHosting`); the replay drives them through
 * these shapes and nothing else. What crosses the wire between a batch
 * process and its client is `@sip/contracts` `Batch`.
 */
import type { Batch, Connections } from "@sip/contracts"
import type { ReplayCli } from "@sip/toolchain"
import type * as Effect from "effect/Effect"

/** A call context the SUT held after the batch and not before it. */
export type HeldContext = Batch.HeldContext

/** What the batch's gate read of the SUT's call contexts. */
export type ContextsReport = Batch.ContextsReport

/** One check the batch's end read, answered apart. */
export type Gate = Batch.Gate

/** What the end's gates read while the batch goes on, over the cells no earlier ask covered. */
export type GatesRead = Batch.GatesLine

/** What a batch process is stood with. */
export interface BatchRequest {
  /** Where the batch's scratch goes. */
  readonly under: string
  /** The one directory holding a side row for every case the batch's cells run, where the cases carry any. */
  readonly rowsDir?: string
  /** The memory box of ONE cell; the batch's is this times `cells`. */
  readonly memoryMax: string
  /** How many cells the batch runs at once. */
  readonly cells: number
  /**
   * The deployment's block for cells routed through its provisioned routing
   * rather than routing the cells script; absent for scripted cells.
   */
  readonly provisioned?: unknown
}

/** An inject one cell's run asks of the harness: its node, its action, the target the node states. */
export type InjectAsk = Batch.InjectLine

/**
 * What performs the injects one cell's run asks: it succeeds once the inject
 * did its work, and fails with the words of its refusal. It never outlasts the
 * batch process's bound on an answer (90 s).
 */
export type Injector = (ask: InjectAsk) => Effect.Effect<void, string>

/** How the calls of a running cell stand, as their callers see them. */
export type CallState = Batch.CallsLine["state"]

/** A batch process, as the batch holds it. */
export interface BatchHost {
  /** Its process, where it says so. */
  readonly pid?: number | undefined
  /**
   * Runs one cell's run-spec in the process, the injects it asks performed by
   * `injector`, refused where none is given; `onSettled` told once where the
   * process says the cell settled while its window runs on, before the run
   * resolves on its cell line; `onCalls` told each change the process says of
   * how the cell's calls stand. An interrupted run hangs its cell up first
   * ({@link hangup}), so its caller goes on once the call has ended.
   */
  readonly run: (
    specPath: string,
    injector?: Injector,
    onSettled?: () => void,
    onCalls?: (state: CallState) => void
  ) => Effect.Effect<ReplayCli.RunReport>
  /** How the process died, if it has; `undefined` while it lives. */
  readonly died: () => string | undefined
  /** Closes the process's input once every cell ended, and resolves on what the SUT still held (`undefined` clean). */
  readonly end: Effect.Effect<string | undefined>
  /** What the gate read of the SUT's call contexts once `end` resolved; `undefined` before, and where the lane reads none. */
  readonly contexts: () => ContextsReport | undefined
  /** Each gate the end read, apart, once `end` resolved; none before, and where the process states none apart. */
  readonly endGates?: () => ReadonlyArray<Gate>
  /** What became of the parties' connections, once `end` resolved; `undefined` before, and where the lane has none. */
  readonly connections?: () => Connections.Told | undefined
  /**
   * Reads the end's gates now, asked when no cell runs: over the cells run
   * since the last ask, which neither a later ask nor the end judges again.
   * Fails with why the process gave no answer.
   */
  readonly gates: () => Effect.Effect<GatesRead, string>
  /**
   * Stops the scripts of the running cells `specs` names by their run-spec, of
   * every one where absent, and ends their calls. Each one's run resolves as
   * `stopped`, naming what stayed open. Resolves once each cell's line came,
   * or the process died, or the bound on the wait passed.
   */
  readonly hangup: (specs?: ReadonlyArray<string>) => Effect.Effect<void>
  /** Hangs up every cell in flight, then ends the process, and resolves once it exited; a process already gone is left. */
  readonly kill: Effect.Effect<void>
  /**
   * Whether `end` ran the gate to its end line, so every cell's end checks
   * are final; read once `end` resolved. Absent where resolving says so.
   */
  readonly judged?: () => boolean
}

/** What a {@link SutHandle.restand} stood the SUT again after: how its process ended, and whether the step claimed that death. */
export interface Restood {
  readonly exit: string
  readonly claimed: boolean
}

/** The lane's SUT, as the batch holds it. */
export interface SutHandle {
  /** Where it publishes Prometheus text, where it publishes any. */
  readonly metrics: string | undefined
  /** What the lane was suspected of as the SUT stood, one line each; absent where nothing looked at it. */
  readonly suspicions?: ReadonlyArray<string>
  /** The process a managed SUT is now; none for a standing one. */
  readonly pid?: () => number
  /**
   * How a managed SUT died, where it has: each death a {@link restand} stood it
   * again after and no step claimed, and the death of the one now stood;
   * `undefined` while none.
   */
  readonly died: () => string | undefined
  /**
   * Stops a managed SUT and resolves once its process exited, so the next
   * batch finds its addresses free; a standing one is left exactly as it was
   * found.
   */
  readonly stop: Effect.Effect<void>
  /**
   * Stands a managed SUT whose process died again, as its orchestrator would,
   * and leaves a running one as it is (`undefined`). The death is the step's
   * only where `claim` is the dead process's pid, the one a step's inject
   * named stopped; any other stays in `died`. Fails with why it could not
   * stand it. Absent where the harness stands no process.
   */
  readonly restand?: (claim?: number) => Effect.Effect<Restood | undefined, string>
}
