/** What a session answers to a call and to a stop (ADR-0092 item 3, appendix §3). */
import * as Schema from "effect/Schema"

/** One error of the type check, at its place in the code the caller sent. */
export const RejectedError = Schema.Struct({ line: Schema.Number, column: Schema.Number, message: Schema.String })
export interface RejectedError extends Schema.Schema.Type<typeof RejectedError> {}

export const FailedError = Schema.Struct({
  tag: Schema.String,
  message: Schema.String,
  defect: Schema.Boolean,
  next: Schema.optionalKey(Schema.String)
})
export interface FailedError extends Schema.Schema.Type<typeof FailedError> {}

const Common = {
  session: Schema.String,
  /** What the call printed. */
  printed: Schema.String,
  /** The characters the answer left out. */
  cut: Schema.optionalKey(Schema.Number),
  /** The texts of `help` and `examples` that the code asked for and did not show, each as it was asked. */
  notShown: Schema.optionalKey(Schema.Array(Schema.String))
}

const Names = Schema.Array(Schema.String)

/** The five ways a call answers. */
export const Answer = Schema.Union([
  Schema.TaggedStruct("Rejected", { ...Common, errors: Schema.Array(RejectedError) }),
  Schema.TaggedStruct("Failed", { ...Common, error: FailedError, names: Names }),
  Schema.TaggedStruct("Done", { ...Common, value: Schema.String, names: Names }),
  Schema.TaggedStruct("Running", { ...Common, id: Schema.String, since: Schema.String, progress: Schema.optionalKey(Schema.String) }),
  Schema.TaggedStruct("Job", { ...Common, id: Schema.Number, kind: Schema.Literals(["campaign", "fuzz"]), page: Schema.String })
])
export type Answer = typeof Answer.Type

/** What a stop did. */
export const Stopped = Schema.Struct({
  session: Schema.String,
  target: Schema.String,
  /** What happened, in one line. */
  said: Schema.String,
  /** The variables the stopped call had set, which stay. */
  names: Names,
  /** Whether the session ended, its variables with it. */
  sessionEnded: Schema.Boolean
})
export interface Stopped extends Schema.Schema.Type<typeof Stopped> {}

/** A stop that names nothing the session has. */
export class NothingToStop extends Schema.TaggedError<NothingToStop>()("NothingToStop", {
  target: Schema.String,
  next: Schema.String
}) {
  override get message(): string {
    return `there is no ${this.target} to stop. ${this.next}`
  }
}
