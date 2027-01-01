/**
 * The operation manifest, `operations/<name>/operation.toml` (`operation.v1`,
 * ADR-0060): what changes the lab and restores it, with the
 * inject, heal and probe rules of ADR-0049 §2.
 */
import * as Schema from "effect/Schema"
import { Name, Params, parseWith, RelativePath, Seconds } from "./manifest-file.js"

/** The schema version an operation manifest states. */
export const SCHEMA = "operation.v1"

/** The manifest's file name in its directory. */
export const FILE = "operation.toml"

/** Each timeout of an operation, in seconds. */
export interface Bounds {
  readonly inject_s: number
  readonly heal_s: number
  readonly probe_s: number
  readonly probe_interval_s: number
}

/** The timeouts an operation takes where its manifest states none. */
export const DEFAULT_BOUNDS: Bounds = { inject_s: 60, heal_s: 120, probe_s: 60, probe_interval_s: 1 }

const Timeouts = Schema.Struct({
  inject_s: Schema.optionalKey(Seconds).annotateKey({ description: "How long `inject` may take, in seconds.", default: DEFAULT_BOUNDS.inject_s }),
  heal_s: Schema.optionalKey(Seconds).annotateKey({ description: "How long `heal` may take, in seconds.", default: DEFAULT_BOUNDS.heal_s }),
  probe_s: Schema.optionalKey(Seconds).annotateKey({ description: "How long the whole probe may take, in seconds: one that answers \"not yet\" is called again within it.", default: DEFAULT_BOUNDS.probe_s }),
  probe_interval_s: Schema.optionalKey(Seconds).annotateKey({ description: "The pause, in seconds, between two calls of a probe that answered \"not yet\".", default: DEFAULT_BOUNDS.probe_interval_s })
})

/** The exit status of a `probe` that answers "not yet" (`EX_TEMPFAIL`). */
export const NOT_YET = 75

const Run = Schema.Struct({
  inject: RelativePath.annotateKey({ description: "What changes the lab." }),
  heal: RelativePath.annotateKey({ description: "What restores it. It always runs, even after an inject that failed or was cut, so running it twice must do no harm." }),
  probe: Schema.optionalKey(RelativePath).annotateKey({ description: `What proves the recovery after \`heal\`: exit 0 recovered, ${NOT_YET} not yet, anything else failed.` })
})

/** What an inject may stop that the lane's orchestrator stands again: the lane's managed system under test. */
export const STOPS = ["system"] as const

/**
 * The file under `SIPRIG_OUT` an inject of an operation that `stops` the
 * system names the process it stopped in (its pid, one line). Its death alone
 * is the step's doing; any other death of the system stays the batch's.
 */
export const STOPPED_FILE = "stopped"

export const Operation = Schema.Struct({
  schema: Schema.Literal(SCHEMA).annotateKey({ description: "The version of this format." }),
  name: Name.annotateKey({ description: "Its directory's name, which a lane binds under `[operations]`." }),
  needs: Schema.optionalKey(Schema.Array(Name)).annotateKey({ description: "The part kinds it reads: a lane that lacks one cannot run a case asking for it." }),
  stops: Schema.optionalKey(Schema.Literals(STOPS)).annotateKey({ description: `system: its inject stops the managed system of the lane, whose pid it writes in the file \`${STOPPED_FILE}\` of SIPRIG_OUT, and the rig starts it again. Any other death of the system fails the batch.` }),
  locks: Schema.optionalKey(Schema.Array(Name)).annotateKey({ description: "Machine-wide locks held from `inject` to `heal`." }),
  params: Schema.optionalKey(Params).annotateKey({ description: "Its parameters with their values, which a lane's `[operations.<name>]` overrides for a case's step." }),
  timeouts: Schema.optionalKey(Timeouts).annotateKey({ description: "How long each of its executables may take." }),
  run: Run.annotateKey({ description: "Its executables, by paths from this directory." })
}).annotate({ description: "operations/<name>/operation.toml: what changes the lab under a call, or before a campaign, and restores it." })
export interface Operation extends Schema.Schema.Type<typeof Operation> {}

/** The timeouts of `operation`: its manifest's, each default where it states none. */
export const boundsOf = (operation: Operation): Bounds => ({ ...DEFAULT_BOUNDS, ...operation.timeouts })

/** The executables an operation names, by the step that runs each. */
export const executablesOf = (operation: Operation): ReadonlyArray<readonly [string, string]> =>
  (["inject", "heal", "probe"] as const).flatMap((step) => {
    const file = operation.run[step]
    return file === undefined ? [] : [[step, file] as const]
  })

/** The operation manifest `file` holds as `text`, or why it is none. */
export const parse = parseWith(Operation, () => undefined)
