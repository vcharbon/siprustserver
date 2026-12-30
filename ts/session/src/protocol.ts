/** What a client asks a session's process, over HTTP on the unix socket of the session's directory. */
import * as Schema from "effect/Schema"
import * as Rpc from "effect/unstable/rpc/Rpc"
import * as RpcGroup from "effect/unstable/rpc/RpcGroup"
import { Answer, NothingToStop, Stopped } from "./answer.ts"

/** The seconds a call waits for its code when it states none, and at most (ADR-0092 item 3). */
export const DEFAULT_WAIT_S = 45
export const MAX_WAIT_S = 50

export const PATH = "/session"

const Evaluate = Rpc.make("Evaluate", { payload: { code: Schema.String, wait: Schema.Number }, success: Answer })

/** Stops a running call by its id, the session by its own, or what a module holds. `by` names another process that asks. */
const Stop = Rpc.make("Stop", { payload: { target: Schema.String, by: Schema.optionalKey(Schema.String) }, success: Stopped, error: NothingToStop })

/** Answered at once by a process that is not blocked. */
const Ping = Rpc.make("Ping")

export class SessionRpc extends RpcGroup.make(Evaluate, Stop, Ping) {}

/** What a session's process is started with, as JSON on its command line. */
export const Start = Schema.Struct({
  id: Schema.String,
  directory: Schema.String,
  workspace: Schema.String,
  /** The files of the modules it serves beside the general functions. */
  modules: Schema.Array(Schema.String),
  /** Milliseconds without a call, nothing running, before it closes. */
  idle: Schema.Number,
  /** What its modules read as `SessionHost.options`. */
  options: Schema.Record(Schema.String, Schema.String)
})
export interface Start extends Schema.Schema.Type<typeof Start> {}

export const StartLine = Schema.fromJsonString(Start)
