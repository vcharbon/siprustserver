/** Why a session gives no answer, each with what to do next. */
import * as Schema from "effect/Schema"

/** No directory of that id. */
export class SessionUnknown extends Schema.TaggedError<SessionUnknown>()("SessionUnknown", {
  id: Schema.String,
  next: Schema.String
}) {
  override get message(): string {
    return `there is no session ${this.id}`
  }
}

/** The session's process has ended, its variables with it. */
export class SessionEnded extends Schema.TaggedError<SessionEnded>()("SessionEnded", {
  id: Schema.String,
  /** How it ended, and its last call. */
  detail: Schema.String,
  next: Schema.String
}) {
  override get message(): string {
    return `session ${this.id} has ended, its variables are lost: ${this.detail}`
  }
}

/** The process runs and does not answer. */
export class SessionBlocked extends Schema.TaggedError<SessionBlocked>()("SessionBlocked", {
  id: Schema.String,
  next: Schema.String
}) {
  override get message(): string {
    return `session ${this.id} does not answer: its process is most likely in a loop that never yields`
  }
}

/** No process came to serve the session. */
export class SessionNotOpened extends Schema.TaggedError<SessionNotOpened>()("SessionNotOpened", {
  detail: Schema.String,
  next: Schema.String
}) {
  override get message(): string {
    return `the session did not open: ${this.detail}`
  }
}
