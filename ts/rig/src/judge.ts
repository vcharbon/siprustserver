/**
 * The judge manifest, `judges/<name>/judge.toml` (`judge.v1`,
 * ADR-0060): what decides a verification over every cell of a scope with
 * its claims and its records. It is a TypeScript module or an executable,
 * exactly one of them.
 */
import * as Schema from "effect/Schema"
import { Name, parseWith, RelativePath, Seconds } from "./manifest-file.js"

/** The schema version a judge manifest states. */
export const SCHEMA = "judge.v1"

/** The manifest's file name in its directory. */
export const FILE = "judge.toml"

/** The bound of a judge whose manifest states none, in seconds. */
export const DEFAULT_JUDGE_S = 120

export const Judge = Schema.Struct({
  schema: Schema.Literal(SCHEMA).annotateKey({ description: "The version of this format." }),
  name: Name.annotateKey({ description: "Its directory's name." }),
  module: Schema.optionalKey(RelativePath).annotateKey({ description: "A TypeScript module whose default export judges, by its path from this directory. In place of `run`." }),
  run: Schema.optionalKey(RelativePath).annotateKey({ description: "An executable that judges: it answers one JSON line per verification on its stdout. In place of `module`." }),
  timeouts: Schema.optionalKey(Schema.Struct({
    judge_s: Schema.optionalKey(Seconds).annotateKey({ description: "How long it may take, in seconds.", default: DEFAULT_JUDGE_S })
  })).annotateKey({ description: "How long the judge may take." })
}).annotate({ description: "judges/<name>/judge.toml: what decides a verification over every cell of a scope, from its claims and a collector's records." })
export interface Judge extends Schema.Schema.Type<typeof Judge> {}

/** The rules a shape cannot state. */
const meaningOf = (judge: Judge): string | undefined =>
  judge.module !== undefined && judge.run !== undefined
    ? "module, run: a judge is a module or an executable, not both"
    : judge.module === undefined && judge.run === undefined
    ? "module, run: a judge names its module or its executable"
    : undefined

/** The judge manifest `file` holds as `text`, or why it is none. */
export const parse = parseWith(Judge, meaningOf)
