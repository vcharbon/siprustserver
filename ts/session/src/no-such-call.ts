/** The refusal of a call id the session does not have. */
import * as Schema from "effect/Schema"

export class NoSuchCall extends Schema.TaggedError<NoSuchCall>()("NoSuchCall", {
  id: Schema.String,
  next: Schema.String
}) {
  override get message(): string {
    return `this session has no call ${this.id}`
  }
}
