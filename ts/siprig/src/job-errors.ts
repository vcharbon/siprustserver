/** Why a job does not start or cannot be read, each with what to do next. */
import * as Schema from "effect/Schema"

/** No job was started. */
export class JobRefused extends Schema.TaggedError<JobRefused>()("JobRefused", { detail: Schema.String, next: Schema.String }) {
  override get message(): string {
    return this.detail
  }
}

/** The job does not hold what was asked of it. */
export class JobUnread extends Schema.TaggedError<JobUnread>()("JobUnread", { detail: Schema.String, next: Schema.String }) {
  override get message(): string {
    return this.detail
  }
}
