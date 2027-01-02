/**
 * The workspace's one configuration file: the site's port, bind address and
 * public URL, the store's database URL, the prebuilt binary directory, the
 * campaign tags its definer declares (`[tags.<name>]`, `[[tag_cases]]`), the
 * named campaigns it runs (`[campaign.<name>]`), and its collection levels
 * (`[collection]`, `@sip/rig` `Collection`: their names and default read here,
 * what they name checked against the rig path before a job opens), the
 * inbox's default anonymisation level (`[anonymise]`, `anonymise-level.ts`),
 * and the site's MCP server (`[mcp]`, `mcp-settings.ts`); beside them, the
 * sections and campaign keys the tooling adds ({@link Sections}).
 *
 * Every key is optional; a key the schema does not name, or a value of the
 * wrong shape, is refused naming its key, because a typo in a configuration
 * file is otherwise silence.
 */
import { Collection, Fields } from "@sip/rig"
import { issueLine, tomlOf } from "@sip/rig/manifest-file"
import * as Effect from "effect/Effect"
import * as Result from "effect/Result"
import * as Schema from "effect/Schema"
import * as AnonymiseLevel from "./anonymise-level.js"
import * as McpSettings from "./mcp-settings.js"
import * as PublicUrl from "./public-url.js"
import type { WorkspacePack } from "./workspace-pack.js"

const Port = Schema.Int.check(Schema.isBetween({ minimum: 1, maximum: 65535 }))

const Text = Schema.String.check(Schema.isNonEmpty())

const Site = Schema.Struct({
  port: Schema.optionalKey(Port).annotateKey({ description: "The port the site listens on; the tooling's own where absent." }),
  bind: Schema.optionalKey(Text).annotateKey({ description: "The address the site binds. Anyone who reaches it uses the site, which asks for no password.", default: PublicUrl.DEFAULT_BIND }),
  public_url: Schema.optionalKey(Text).annotateKey({ description: "The origin every printed link is built under; where absent, the bound address and port, and the machine's full host name where it binds every address." })
})

const Database = Schema.Struct({
  url: Schema.optionalKey(Text).annotateKey({ description: "The result store: a postgresql:// URL with the host, the port and the user the server needs; the workspace's own postgres where absent." })
})

const Tools = Schema.Struct({
  bin_dir: Schema.optionalKey(Text).annotateKey({ description: "The directory of prebuilt binaries, relative to the workspace or absolute." })
})

/** A campaign tag: what its cases do, and what a lane does with them unless its file says otherwise. */
export const Tag = Schema.Struct({
  label: Text.annotateKey({ description: "What the campaign page offers it as." }),
  warning: Schema.optionalKey(Text).annotateKey({ description: "What the page shows before a run takes its cases." }),
  default: Schema.Literals(["exclude", "run"]).annotateKey({ description: "What a campaign does with its cases on a lane whose [tags] does not name it: exclude leaves them out, run runs them." }),
  alone: Schema.optionalKey(Schema.Boolean).annotateKey({ description: "true: its cases disrupt calls running at the same time, so each runs with nothing else on its lane.", default: false })
})
export interface Tag extends Schema.Schema.Type<typeof Tag> {}

/** A tag put on case files that cannot state it themselves, such as built-in ones. */
export const TagCases = Schema.Struct({
  tag: Text.annotateKey({ description: "The tag, one of [tags]." }),
  cases: Schema.Array(Text).annotateKey({ description: "Globs over case file names, as `--cases` reads them." })
})
export interface TagCases extends Schema.Schema.Type<typeof TagCases> {}

/** The keys of a named campaign every tooling reads: its own page and run history, over the case files its globs match. */
export const CAMPAIGN_FIELDS = {
  title: Schema.optionalKey(Text).annotateKey({ description: "Its name on the page; its own name where absent." }),
  cases: Schema.NonEmptyArray(Text).annotateKey({ description: "Globs over case file names, as `--cases` reads them." }),
  lanes: Schema.optionalKey(Schema.NonEmptyArray(Text)).annotateKey({ description: "The lanes a run takes when it names none; where absent, the first lane that can run and those that may run with it." }),
  allow: Schema.optionalKey(Schema.Array(Text)).annotateKey({ description: "Tags whose cases the campaign takes by itself, as `--allow` does." }),
  setup: Schema.optionalKey(Schema.Array(Text)).annotateKey({ description: "Operations a run injects after the provisioning, in this order, and heals in reverse at its end, however it ends." })
}

const NamedCampaign = Schema.Struct(CAMPAIGN_FIELDS)

/** A named campaign as every tooling reads it. */
export interface NamedCampaign extends Schema.Schema.Type<typeof NamedCampaign> {}

/** The sections every tooling's file holds, the named campaigns and the collection levels apart. */
const BASE_FIELDS = {
  site: Schema.optionalKey(Site).annotateKey({ description: "Where the site listens." }),
  database: Schema.optionalKey(Database).annotateKey({ description: "Where results are stored." }),
  tools: Schema.optionalKey(Tools).annotateKey({ description: "Where the binaries a run starts are." }),
  anonymise: Schema.optionalKey(AnonymiseLevel.Section).annotateKey({ description: "What is faked in a capture that enters the workspace." }),
  mcp: Schema.optionalKey(McpSettings.Section).annotateKey({ description: "This table, even empty, serves /mcp, where an AI agent runs code and shell commands: whoever holds its token has a shell as the site's user. No /mcp without it." }),
  tags: Schema.optionalKey(Schema.Record(Schema.String, Tag)).annotateKey({ description: "[tags.<name>]: a mark on cases that should not run in every campaign, which each lane decides on in its own [tags]." }),
  tag_cases: Schema.optionalKey(Schema.Array(TagCases)).annotateKey({ description: "[[tag_cases]]: a tag put on case files that cannot state it themselves, such as built-in ones." })
}

/** The configuration as every tooling reads it. */
export interface Base extends Schema.Schema.Type<Schema.Struct<typeof BASE_FIELDS>> {
  readonly campaign?: Readonly<Record<string, NamedCampaign>>
  readonly collection?: Collection.Collection
}

/** Struct fields that decode with no service, as every key of the file does. */
export type Fields = { readonly [x: string]: Schema.Struct.Fields[string] & { readonly "DecodingServices": never } }

/** What a tooling adds to the file: its own sections, its own keys of a named campaign, and the checks its values' shapes cannot state. */
export interface Sections<F extends Fields, C extends Fields> {
  readonly fields: F
  readonly campaignFields: C
  /** Why a configuration that reads does not hold for the tooling, naming the key; `undefined` where it holds. */
  readonly check: (config: Config<F, C>) => string | undefined
}

const schemaOf = <F extends Fields, C extends Fields>(fields: F, campaignFields: C) =>
  Schema.Struct({
    ...BASE_FIELDS,
    ...fields,
    campaign: Schema.optionalKey(Schema.Record(Schema.String, Schema.Struct({ ...CAMPAIGN_FIELDS, ...campaignFields }))).annotateKey({
      description: "[campaign.<name>]: a campaign with its own page and run history; its name is of lower-case letters, digits and dashes."
    }),
    collection: Schema.optionalKey(Schema.Record(Schema.String, Schema.Unknown))
  })

/** The configuration of a tooling adding the sections `F` and the campaign keys `C`. */
export type Config<F extends Fields, C extends Fields> =
  & Omit<Schema.Schema.Type<ReturnType<typeof schemaOf<F, C>>>, "collection">
  & { readonly collection?: Collection.Collection }

/** Why a file is no configuration: the file, and the key at fault where one is. */
export class Invalid extends Schema.TaggedError<Invalid>()("ConfigFile.Invalid", {
  file: Schema.String,
  reason: Schema.String
}) {
  override get message(): string {
    return `${this.file}: ${this.reason}`
  }
}

/** A tag's name stands in a comma-separated `--allow` and in a skip's reason; a campaign's names session directories and URLs. */
const SLUG = /^[a-z0-9][a-z0-9-]*$/

/** Why a named campaign does not hold: a name that is no slug, or a tag it allows that no one declared. */
const campaignMeaningOf = (config: Base): string | undefined => {
  for (const [name, campaign] of Object.entries(config.campaign ?? {})) {
    if (!SLUG.test(name)) return `campaign.${name}: a campaign name is lower-case letters, digits and dashes`
    const unknown = (campaign.allow ?? []).filter((tag) => !Object.hasOwn(config.tags ?? {}, tag))
    if (unknown.length > 0) return `campaign.${name}.allow: names ${unknown.join(", ")}, no declared tag`
  }
  return undefined
}

/** The checks a value's shape cannot state: a tag's name, a named campaign, a public URL `public-url.ts` takes, a postgres URL. */
const meaningOf = (pack: WorkspacePack, config: Base): string | undefined => {
  const misnamed = Object.keys(config.tags ?? {}).find((name) => !SLUG.test(name))
  if (misnamed !== undefined) return `tags.${misnamed}: a tag name is lower-case letters, digits and dashes`
  const campaign = campaignMeaningOf(config)
  if (campaign !== undefined) return campaign
  const stated = config.site?.public_url
  if (stated !== undefined) {
    const setting = { stated, bind: PublicUrl.DEFAULT_BIND, port: pack.sitePort }
    const derived = PublicUrl.derive(pack.variables, setting, "")
    if (Result.isFailure(derived)) return `site.public_url: ${derived.failure.slice(pack.variables.publicUrl.length + 1)}`
  }
  const url = config.database?.url
  if (url !== undefined) {
    const parsed = URL.parse(url)
    if (parsed === null || (parsed.protocol !== "postgresql:" && parsed.protocol !== "postgres:")) {
      return `database.url: not a postgresql:// URL: ${url}`
    }
  }
  return undefined
}

/** The reading of `pack`'s configuration file, its sections added: its schema, {@link parse} and {@link decodeText}. */
export const make = <F extends Fields, C extends Fields>(
  pack: WorkspacePack,
  sections: Sections<F, C>
) => {
  const schema = schemaOf(sections.fields, sections.campaignFields)
  const decoder = schema as unknown as Schema.Decoder<Readonly<Record<string, unknown>>>
  const decode = Schema.decodeUnknownResult(decoder, { onExcessProperty: "error", errors: "first" })
  const parse = (file: string, text: string): Result.Result<Config<F, C>, Invalid> => {
    const invalid = (reason: string) => Result.fail(new Invalid({ file, reason }))
    const raw = tomlOf(text)
    if (Result.isFailure(raw)) return invalid(raw.failure)
    const decoded = decode(raw.success)
    if (Result.isFailure(decoded)) return invalid(issueLine(decoded.failure.message, pack.configFile, () => Fields.ofSchema(schema)))
    const { collection, ...rest } = decoded.success
    const levels = collection === undefined ? Result.succeed(undefined) : Collection.collectionOf(collection)
    if (Result.isFailure(levels)) return invalid(`collection.${levels.failure}`)
    const named = Collection.levelsOf(levels.success)
    if (Result.isFailure(named)) return invalid(named.failure)
    const config = (levels.success === undefined ? rest : { ...rest, collection: levels.success }) as Config<F, C>
    const unmeant = meaningOf(pack, config) ?? sections.check(config)
    return unmeant === undefined ? Result.succeed(config) : invalid(unmeant)
  }
  const decodeText = (file: string, text: string): Effect.Effect<Config<F, C>, Invalid> =>
    Result.match(parse(file, text), { onSuccess: Effect.succeed, onFailure: Effect.fail })
  const Form = schema.mapFields((fields) => ({
    ...fields,
    collection: Schema.optionalKey(Collection.Collection).annotateKey({
      description: "`[collection.<name>]`: a level, what it sets collectors to; one it does not name keeps its manifest's `default`. `default`: the level a job takes when it names none with `--collection`; `standard`, each collector's own default, where absent."
    })
  })).annotate({ description: `The configuration of the workspace, ${pack.configFile} at its root. Every key is optional, and an exported variable of the same meaning wins over it.` })
  return { Config: schema, Form, parse, decodeText }
}
