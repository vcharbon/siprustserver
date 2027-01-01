/** The files a pack and a workspace write, each with the keys it may state (`fields.ts`): what a session's `help` gives under a format's name. */
import type * as Schema from "effect/Schema"
import * as Collector from "./collector.js"
import { type Field, ofDocument, ofSchema } from "./fields.js"
import * as Judge from "./judge.js"
import * as Lane from "./lane.js"
import * as Operation from "./operation.js"
import * as Pack from "./pack.js"
import { TARGETS_DIR } from "./part.js"
import * as Preparer from "./preparer.js"
import type { PartSchema } from "./rig-path.js"

/** A kind of file the rig reads. */
export interface Format {
  readonly name: string
  /** What such a file is, its schema's own description. */
  readonly summary: string
  readonly fields: () => ReadonlyArray<Field>
}

/** The format `name` of the files `schema` decodes, its summary `schema`'s description. */
export const of = (name: string, schema: Schema.Top): Format => ({
  name,
  summary: String(schema.ast.annotations?.["description"] ?? ""),
  fields: () => ofSchema(schema)
})

/** The lane file and the manifests of the rig path. */
export const OF_THE_RIG: ReadonlyArray<Format> = [
  of("lane", Lane.Form),
  of(Pack.FILE, Pack.Pack),
  of(Collector.FILE, Collector.Collector),
  of(Judge.FILE, Judge.Judge),
  of(Operation.FILE, Operation.Operation),
  of(Preparer.FILE, Preparer.Preparer)
]

/** What every part file may write in place of a value (`expand.ts`). */
const REFERENCES = "Any string of the file may hold `${VAR}` or `${VAR:-default}`, read from the environment as the lanes are loaded: a variable unset or empty, with no default, " +
  "holds out the lanes that name the file. `$${VAR}` is kept as the text `${VAR}`, for what reads the file later."

/** The format of the part files of a kind, `targets/<kind>`. */
export const ofPart = ({ kind, schema }: PartSchema): Format => ({
  name: `${TARGETS_DIR}/${kind}`,
  summary: [...(typeof schema["description"] === "string" ? [schema["description"]] : []), REFERENCES].join(" "),
  fields: () => ofDocument(schema)
})

export * as Formats from "./formats.js"
