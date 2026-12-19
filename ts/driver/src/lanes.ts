/**
 * `LanePresets` — which real systems a lane NAME means.
 *
 * A campaign names its lanes in the deployment's own vocabulary, and the
 * interpreter's `LaneSpec` says what each one binds, spawns or dials. Only the
 * deployment can map one to the other, so this is a seam and its default refuses
 * every lane by name.
 *
 * Refusing is the whole point. A guessed lane block would run a case against
 * whatever process happened to be listening, and report the result as if the
 * campaign had asked for it.
 */
import type { Campaign, Pivot } from "@sip/contracts"
import * as Context from "effect/Context"
import * as Effect from "effect/Effect"
import * as Layer from "effect/Layer"
import * as Schema from "effect/Schema"
import type { LaneBlock } from "./run-spec.js"

/** The `case.lanes` key whose verdict holds for every lane the document does not name. */
export const ANY_LANE = "*"

/** The lane the campaign named is not one this composition can run; the message is the reason. */
export class LaneUnknown extends Schema.TaggedError<LaneUnknown>()("Driver.LaneUnknown", {
  lane: Schema.String,
  detail: Schema.String
}) {
  override get message(): string {
    return `lane '${this.lane}': ${this.detail}`
  }
}

/**
 * The lane runs no cell of this document: it cannot place what the case asks
 * of it (more called parties than it has addresses, say). The cell is a skip
 * whose lane verdict is `blocked:<reason>`, as one the document states, never
 * a crash.
 */
export class LaneNotRunnable extends Schema.TaggedError<LaneNotRunnable>()("Driver.LaneNotRunnable", {
  lane: Schema.String,
  reason: Schema.String
}) {
  override get message(): string {
    return `lane '${this.lane}' does not run this case: ${this.reason}`
  }
}

export interface Interface {
  /** The interpreter lane block this cell, of the document `pivot`, runs on. */
  readonly laneOf: (
    cell: Campaign.PivotReplayCell,
    pivot: Pivot.PivotV3
  ) => Effect.Effect<LaneBlock, LaneUnknown | LaneNotRunnable>
}

export class Service extends Context.Service<Service, Interface>()("@sip/driver/LanePresets") {}

/** The default: no lane is known, so no cell runs until a deployment says how. */
export const layer = Layer.succeed(
  Service,
  Service.of({
    laneOf: (cell) =>
      Effect.fail(
        new LaneUnknown({
          lane: cell.lane,
          detail:
            "no lane presets are composed — substitute LanePresets.layerWith to say what this " +
            "lane binds, spawns or dials"
        })
      )
  })
)

/** A deployment's own presets. */
export const layerWith = (
  laneOf: (cell: Campaign.PivotReplayCell, pivot: Pivot.PivotV3) => Effect.Effect<LaneBlock, LaneUnknown | LaneNotRunnable>
): Layer.Layer<Service> => Layer.succeed(Service, Service.of({ laneOf }))

export * as LanePresets from "./lanes.js"
