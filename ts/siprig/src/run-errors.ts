/** Why cases do not run, each error with what to do next. */
import * as Schema from "effect/Schema"

/** Another run is in progress on the lane. */
export class LaneHeld extends Schema.TaggedError<LaneHeld>()("LaneHeld", {
  lane: Schema.String,
  /** Who runs on it, and since when. */
  by: Schema.String,
  next: Schema.String
}) {
  override get message(): string {
    return `the lane ${this.lane} is in use: ${this.by}`
  }
}

/** The lane cannot take a call now. */
export class LaneUnready extends Schema.TaggedError<LaneUnready>()("LaneUnready", {
  lane: Schema.String,
  detail: Schema.String,
  next: Schema.String
}) {
  override get message(): string {
    return `the lane ${this.lane} is not ready: ${this.detail}`
  }
}

/** No lane has this name. */
export class LaneUnknown extends Schema.TaggedError<LaneUnknown>()("LaneUnknown", {
  lane: Schema.String,
  detail: Schema.String,
  next: Schema.String
}) {
  override get message(): string {
    return this.detail
  }
}

/** Cases that cannot run, each named with why. */
export class CaseBroken extends Schema.TaggedError<CaseBroken>()("CaseBroken", { detail: Schema.String, next: Schema.String }) {
  override get message(): string {
    return this.detail
  }
}
