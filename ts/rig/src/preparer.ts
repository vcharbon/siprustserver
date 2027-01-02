/**
 * The preparer manifest, `preparers/<name>/preparer.toml` (`preparer.v1`):
 * what writes the configuration a managed lane's system is stood with for
 * one batch of a capture replay, from the cases the batch runs. It is wired
 * on each lane naming every part kind it `needs`, one preparer per lane at
 * most ({@link wiredOn}); a lane it is wired on stands its system with what
 * `prepare` wrote (`preparer-run.ts`).
 */
import * as Schema from "effect/Schema"
import type * as Lanes from "./lanes.js"
import { Name, Params, parseWith, RelativePath, Seconds } from "./manifest-file.js"

/** The schema version a preparer manifest states. */
export const SCHEMA = "preparer.v1"

/** The manifest's file name in its directory. */
export const FILE = "preparer.toml"

/** The directory of the preparers under a root of the rig path. */
export const DIR = "preparers"

/** The bound of a `prepare` whose manifest states none, in seconds. */
export const DEFAULT_PREPARE_S = 120

export const Preparer = Schema.Struct({
  schema: Schema.Literal(SCHEMA).annotateKey({ description: "The version of this format." }),
  name: Name.annotateKey({ description: "Its directory's name." }),
  needs: Schema.Array(Name).annotateKey({ description: "The part kinds a lane names for the preparer to run there, one at least." }),
  routes: Schema.optionalKey(Schema.Boolean).annotateKey({ description: "true: what it writes routes each call as its capture shows, so the lane has `scripted-routing` on a capture replay.", default: false }),
  params: Schema.optionalKey(Params).annotateKey({ description: "Its parameters with their values; a replay overrides those that are strings." }),
  timeouts: Schema.optionalKey(Schema.Struct({
    prepare_s: Schema.optionalKey(Seconds).annotateKey({ description: "How long `prepare` may take, in seconds.", default: DEFAULT_PREPARE_S })
  })).annotateKey({ description: "How long its executable may take." }),
  run: Schema.Struct({
    prepare: RelativePath.annotateKey({ description: "What writes the system's configuration from the cases of the batch, before the system starts." })
  }).annotateKey({ description: "Its executable, by its path from this directory." })
}).annotate({ description: "preparers/<name>/preparer.toml: what writes the configuration a managed system starts with for one batch of a capture replay." })
export interface Preparer extends Schema.Schema.Type<typeof Preparer> {}

/** The bound of `preparer`'s `prepare`, in milliseconds. */
export const prepareMsOf = (preparer: Preparer): number => (preparer.timeouts?.prepare_s ?? DEFAULT_PREPARE_S) * 1000

/**
 * Why the parameters a replay states for `preparer` do not hold against its
 * manifest's `[params]` (`<key>: …`): a key it does not declare, or one whose
 * default is no string, a stated parameter being one; `undefined` where they
 * hold.
 */
export const paramsRefusalOf = (preparer: Preparer, stated: Readonly<Record<string, string>>): string | undefined => {
  const declared = preparer.params ?? {}
  for (const key of Object.keys(stated)) {
    if (!Object.hasOwn(declared, key)) return `${key}: the preparer's [params] declares no ${key}`
    const value = declared[key]
    if (typeof value !== "string") return `${key}: the preparer's [params] states ${Array.isArray(value) ? "a list" : `a ${typeof value}`}, a stated parameter is a string`
  }
  return undefined
}

/** The preparer manifest `file` holds as `text`, or why it is none. */
export const parse = parseWith(Preparer, (manifest) => (manifest.needs.length === 0 ? "needs: names no part kind" : undefined))

/**
 * The one preparer of `preparers` wired on `lane`: the one whose every needed
 * part kind the lane names; `undefined` where none is; why, where several are.
 */
export const wiredOn = <P extends { readonly name: string; readonly manifest: Preparer }>(
  preparers: ReadonlyMap<string, P>,
  lane: Lanes.Loaded
): { readonly wired: P | undefined } | { readonly refused: string } => {
  const wired = [...preparers.values()].filter((one) => one.manifest.needs.every((kind) => lane.parts.has(kind)))
  return wired.length > 1
    ? { refused: `${lane.id}: preparers ${wired.map((one) => one.name).join(", ")} are each wired on it, a lane takes one at most` }
    : { wired: wired[0] }
}
