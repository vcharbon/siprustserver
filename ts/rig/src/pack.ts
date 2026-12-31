/**
 * The pack manifest, `pack.toml` at a pack's root (`pack.v1`, ADR-0060
 * appendix §16): one product's name and wrapper, what its image adds, its
 * provisioning, its case sources, the campaigns it declares, its deployment module and default lanes,
 * the modules others import from it by name,
 * the lane lists of the ready delta classifier, the component name its code
 * is recorded under, and the paths of its tree
 * that decide what an extraction and a cut produce.
 */
import * as Schema from "effect/Schema"
import { join } from "node:path"
import { Name, parseWith, RelativePath, Text } from "./manifest-file.js"

/** The schema version a pack manifest states. */
export const SCHEMA = "pack.v1"

/** The manifest's file name at the pack's root. */
export const FILE = "pack.toml"

const Image = Schema.Struct({
  /** OS packages the pack's image adds to the base image. */
  packages: Schema.optionalKey(Schema.Array(Text)),
  /** The directory of the product binaries the image carries, the replay one included when it registers. */
  binaries: Schema.optionalKey(RelativePath),
  /** An executable of the pack's tree the image's build runs once, the tree and the packages in place. */
  setup: Schema.optionalKey(RelativePath)
})

const Provision = Schema.Struct({
  /** The command run once per job before any batch; empty, no provisioning. */
  run: Schema.String
})

const Cases = Schema.Struct({
  /** Modules whose default export is the compiled cells they yield (`case-source.ts`). */
  sources: Schema.Array(RelativePath)
})

/**
 * A campaign the pack declares (`[campaign.<name>]`): its own page and run
 * history, the case sources a run of it reads and the lanes it takes where
 * the run names none. Its sources are read as a run's `--sources` reads
 * them, so a pack's own campaign verb may stand a name it resolves itself;
 * they are no path the manifest holds to exist.
 */
const Campaign = Schema.Struct({
  /** Its name on the page; absent, the campaign's own name. */
  title: Schema.optionalKey(Text),
  sources: Schema.NonEmptyArray(RelativePath),
  /** The lanes a run takes where it names none; absent, every lane. */
  lanes: Schema.optionalKey(Schema.NonEmptyArray(Name))
})

/** A module of a package, as an import names it: `<package>/<path>`. */
const ModuleName = Text.check(
  Schema.isPattern(/^(@[^/\s]+\/)?[^@./\s][^/:\s]*\/[^\s]+$/, { title: "a module by its name, <package>/<path>" })
)

const Modules = Schema.Struct({
  /** The module filling the pipeline and corpus seams. */
  deployment: Schema.optionalKey(RelativePath),
  /** The directory of the default lane and part files. */
  lanes: Schema.optionalKey(RelativePath),
  /** The module of an agent's session (`@sip/session` `SessionModule`): the pack's own functions, their help and examples. */
  session: Schema.optionalKey(RelativePath),
  /**
   * The modules that a session's code and the case files of a workspace import
   * by name, each as it resolves from the pack: one of its own where its
   * `package.json` exports it, or one of a package it depends on.
   */
  imports: Schema.optionalKey(Schema.Array(ModuleName))
})

const Deltas = Schema.Struct({
  /**
   * The directory of the lane lists (`<name>.json`, ADR-0062 item 4) of the
   * base's ready classifier over the generic delta rows, which a lane's
   * `[differences] delta_list` names.
   */
  lists: RelativePath
})

/** The paths of the pack's tree whose content decides a step's output: a change under one re-runs the step. */
const Decides = Schema.Struct({
  extraction: Schema.optionalKey(Schema.Array(RelativePath)),
  cut: Schema.optionalKey(Schema.Array(RelativePath))
})

export const Pack = Schema.Struct({
  schema: Schema.Literal(SCHEMA),
  name: Name,
  /** What every page shows beside the rig's name. */
  title: Text,
  /** The command a user types. */
  wrapper: Name,
  /** The component a run records the pack's code under; default its `name`. */
  component: Schema.optionalKey(Name),
  image: Schema.optionalKey(Image),
  provision: Schema.optionalKey(Provision),
  cases: Schema.optionalKey(Cases),
  campaign: Schema.optionalKey(Schema.Record(Schema.String, Campaign)),
  modules: Schema.optionalKey(Modules),
  deltas: Schema.optionalKey(Deltas),
  decides: Schema.optionalKey(Decides)
})
export interface Pack extends Schema.Schema.Type<typeof Pack> {}

/** The component a run records the pack's code under. */
export const componentOf = (pack: Pack): string => pack.component ?? pack.name

/** A path the manifest names that exists in the pack's tree: its dotted key, the path, and whether it is a directory. */
export interface NamedPath {
  readonly key: string
  readonly path: string
  readonly is: "file" | "directory" | "either"
}

/** A module a pack offers by name, and the file, absolute, its name resolves from. */
export interface OfferedModule {
  readonly name: string
  readonly from: string
}

/** The modules the pack at `dir` offers by name. */
export const importsOf = (dir: string, pack: Pack): ReadonlyArray<OfferedModule> =>
  (pack.modules?.imports ?? []).map((name) => ({ name, from: join(dir, FILE) }))

/** Every path the manifest names that the pack's tree holds; the image's binaries are the image's. */
export const pathsOf = (pack: Pack): ReadonlyArray<NamedPath> => [
  ...(pack.cases?.sources ?? []).map((path): NamedPath => ({ key: "cases.sources", path, is: "file" })),
  ...(pack.modules?.deployment === undefined ? [] : [{ key: "modules.deployment", path: pack.modules.deployment, is: "file" } as const]),
  ...(pack.modules?.lanes === undefined ? [] : [{ key: "modules.lanes", path: pack.modules.lanes, is: "directory" } as const]),
  ...(pack.modules?.session === undefined ? [] : [{ key: "modules.session", path: pack.modules.session, is: "file" } as const]),
  ...(pack.deltas === undefined ? [] : [{ key: "deltas.lists", path: pack.deltas.lists, is: "directory" } as const]),
  ...(pack.decides?.extraction ?? []).map((path): NamedPath => ({ key: "decides.extraction", path, is: "either" })),
  ...(pack.decides?.cut ?? []).map((path): NamedPath => ({ key: "decides.cut", path, is: "either" }))
]

/** A campaign's name stands in a run's `--campaign`, its session directories and its page's URL. */
const CAMPAIGN_NAME = /^[a-z0-9][a-z0-9-]*$/

/** Why a manifest that decodes does not hold: a campaign whose name is no slug. */
const meaningOf = (pack: Pack): string | undefined => {
  const misnamed = Object.keys(pack.campaign ?? {}).find((name) => !CAMPAIGN_NAME.test(name))
  return misnamed === undefined ? undefined : `campaign.${misnamed}: a campaign name is lower-case letters, digits and dashes`
}

/** The pack manifest `file` holds as `text`, or why it is none. */
export const parse = parseWith(Pack, meaningOf)
