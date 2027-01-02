/**
 * The pack manifest, `pack.toml` at a pack's root (`pack.v1`,
 * ADR-0060): one product's name and wrapper, what its image adds, its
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
  packages: Schema.optionalKey(Schema.Array(Text)).annotateKey({ description: "Debian packages the pack's image adds to the base image." }),
  binaries: Schema.optionalKey(RelativePath).annotateKey({ description: "The directory of the product's binaries the image carries in /opt/siprig/bin, each link followed: build output, which the checkout may ignore." }),
  setup: Schema.optionalKey(RelativePath).annotateKey({ description: "An executable of the pack the image's build runs once as root in /opt/siprig/pack, the packages and the pack's files in place. SIPRIG_BUILD_CACHE names a directory kept between builds." })
})

const Provision = Schema.Struct({
  run: Schema.String.annotateKey({ description: "The command run once per job before any batch; empty, no provisioning." })
})

const Cases = Schema.Struct({
  sources: Schema.Array(RelativePath).annotateKey({ description: "Modules whose default export is the list of compiled cells they yield, and whose `checks` export, if any, holds a check in code by case." })
})

/**
 * A campaign the pack declares (`[campaign.<name>]`): its own page and run
 * history, the case sources a run of it reads and the lanes it takes where
 * the run names none. Its sources are read as a run's `--sources` reads
 * them, so a pack's own campaign verb may stand a name it resolves itself;
 * they are no path the manifest holds to exist.
 */
const Campaign = Schema.Struct({
  title: Schema.optionalKey(Text).annotateKey({ description: "Its name on the page; its own name where absent." }),
  sources: Schema.NonEmptyArray(RelativePath).annotateKey({ description: "The case sources a run of it reads." }),
  lanes: Schema.optionalKey(Schema.NonEmptyArray(Name)).annotateKey({ description: "The lanes a run takes where it names none; every lane where absent." })
})

/** A module of a package, as an import names it: `<package>/<path>`. */
const ModuleName = Text.check(
  Schema.isPattern(/^(@[^/\s]+\/)?[^@./\s][^/:\s]*\/[^\s]+$/, { title: "a module by its name, <package>/<path>" })
)

const Modules = Schema.Struct({
  deployment: Schema.optionalKey(RelativePath).annotateKey({ description: "The module that fills the seams of the pipeline and the corpus." }),
  lanes: Schema.optionalKey(RelativePath).annotateKey({ description: "The directory of the default lanes and parts, which a run naming no workspace reads." }),
  session: Schema.optionalKey(RelativePath).annotateKey({ description: "The module of an agent's session: the pack's own functions, their help and examples." }),
  imports: Schema.optionalKey(Schema.Array(ModuleName)).annotateKey({
    description: "The modules that a session's code and the case files of a workspace import by name, each `<package>/<path>` as it resolves from the pack: one its own package.json exports, or one of a package it depends on."
  })
})

const Deltas = Schema.Struct({
  lists: RelativePath.annotateKey({ description: "The directory of the lane lists, <name>.json each, that a lane's `[differences] delta_list` names (ADR-0062)." })
})

/** The paths of the pack's tree whose content decides a step's output: a change under one re-runs the step. */
const Decides = Schema.Struct({
  extraction: Schema.optionalKey(Schema.Array(RelativePath)).annotateKey({ description: "Files and directories that decide what an extraction gives." }),
  cut: Schema.optionalKey(Schema.Array(RelativePath)).annotateKey({ description: "Files and directories that decide what a cut gives." })
})

export const Pack = Schema.Struct({
  schema: Schema.Literal(SCHEMA).annotateKey({ description: "The version of this format." }),
  name: Name.annotateKey({ description: "The pack in one word." }),
  title: Text.annotateKey({ description: "What every page shows beside the rig's name." }),
  wrapper: Name.annotateKey({ description: "The command a user types, which the image's build writes." }),
  component: Schema.optionalKey(Name).annotateKey({ description: "The component a run records the pack's code under; its `name` where absent." }),
  image: Schema.optionalKey(Image).annotateKey({ description: "What the pack's image adds to the base image." }),
  provision: Schema.optionalKey(Provision).annotateKey({ description: "What prepares the lab for a job." }),
  cases: Schema.optionalKey(Cases).annotateKey({ description: "Where the pack's cases are." }),
  campaign: Schema.optionalKey(Schema.Record(Schema.String, Campaign)).annotateKey({ description: "[campaign.<name>]: a campaign with its own page and run history." }),
  modules: Schema.optionalKey(Modules).annotateKey({ description: "The modules and files the rig takes from the pack, by paths from this one." }),
  deltas: Schema.optionalKey(Deltas).annotateKey({ description: "What classifies the differences of a lane's cells from their reference." }),
  decides: Schema.optionalKey(Decides).annotateKey({ description: "The paths whose content decides a step's output: a change under one runs the step again." })
}).annotate({ description: "What one product adds to the rig, at the root of its pack." })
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
