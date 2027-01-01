/**
 * The base's workspace (`@sip/workspace`) for a pack that ships no workspace
 * command of its own: the `SIPRIG_*` variables, `rig.toml` with the generic
 * sections and `[cut]` (the Call-ID derivation a cut joins legs by), no directory beyond the generic ones, the store's `siprig`
 * database in the workspace's own postgres on port 5499, the site on 5175,
 * the rig path over the pack `SIPRIG_PACK` names and the workspace, and the
 * campaign tags its `rig.toml` declares.
 */
import { BasicCase } from "@sip/basic-case"
import { Formats, RigPath } from "@sip/rig"
import { ConfigFile, Layout, WorkspaceEnv, type WorkspacePack } from "@sip/workspace"
import * as CampaignTags from "@sip/workspace/campaign-tags"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as Schema from "effect/Schema"

export const PACK: WorkspacePack.WorkspacePack<never> = {
  variables: {
    workspace: "SIPRIG_WORKSPACE",
    artifacts: "SIPRIG_ARTIFACTS",
    sessions: "SIPRIG_SESSIONS",
    census: "SIPRIG_CENSUS",
    pcaps: "SIPRIG_PCAPS",
    pcapRoots: "SIPRIG_PCAP_ROOTS",
    locks: "SIPRIG_LOCKS",
    binDir: "SIPRIG_BIN_DIR",
    bind: "SIPRIG_SITE_BIND",
    publicUrl: "SIPRIG_SITE_URL",
    port: "SIPRIG_SITE_PORT"
  },
  configFile: "rig.toml",
  directories: {},
  database: "siprig",
  databasePort: 5499,
  initCommand: "siprig-workspace init",
  sitePort: 5175
}

const Cut = Schema.Struct({
  call_id_derivation: Schema.optionalKey(Schema.Literals(["none", "counter-prefix"])).annotateKey({
    description: "How the system under test derives the Call-ID of a leg it dials, which joins a captured call's legs: none, or counter-prefix, `<n>-<base>`.",
    default: "none"
  })
})

/** `rig.toml` read with the generic sections and the base's `[cut]`. */
export const RigToml = ConfigFile.make(PACK, { fields: { cut: Schema.optionalKey(Cut).annotateKey({ description: "How a capture is cut into cases." }) }, campaignFields: {}, check: () => undefined })

/** What a workspace writes beside its lanes and its plug-ins: `rig.toml`, and the cases of the base's form. */
export const FORMATS: ReadonlyArray<Formats.Format> = [
  Formats.of(PACK.configFile, RigToml.Form),
  Formats.of("@sip/basic-case", BasicCase)
]

export const { configOf, apply } = WorkspaceEnv.make(PACK, RigToml.decodeText)

export const { layoutOf, of } = Layout.make(PACK)

/** No tag declared: a run with no workspace, or one holding no `rig.toml`. */
const NO_TAGS: CampaignTags.Declared = { file: "", tags: {}, tagCases: [] }

/**
 * The campaign tags the workspace at `root` declares in its `rig.toml`
 * (`[tags]`, `[[tag_cases]]`): none where `root` is undefined or holds no
 * `rig.toml`; a `rig.toml` that does not read is refused, naming it.
 */
export const declaredOf = (root: string | undefined) =>
  Effect.gen(function*() {
    if (root === undefined) return NO_TAGS
    const layout = layoutOf(root)
    const held = yield* (yield* FileSystem.FileSystem).exists(layout.config).pipe(Effect.orElseSucceed(() => false))
    if (!held) return NO_TAGS
    return yield* CampaignTags.declaredIn(Effect.map(configOf(layout), (config) => ({ file: layout.config, config }))).pipe(
      Effect.mapError((refused) => refused.reason)
    )
  })

/** The variable naming the pack's directory in the image. */
export const PACK_VARIABLE = "SIPRIG_PACK"

/** The pack's directory `env` names, `undefined` where it names none. */
export const packDirOf = (env: NodeJS.ProcessEnv): string | undefined =>
  env[PACK_VARIABLE] === "" ? undefined : env[PACK_VARIABLE]

/**
 * The rig path over the pack `env` names and the workspace at `layout`
 * loaded (`@sip/rig` `RigPath.load`): a plug-in the rig refuses refuses the
 * workspace at `check`, naming its file, as the site would at start.
 */
export const verifyRigPath = (env: NodeJS.ProcessEnv) => (layout: Layout.Base) =>
  Effect.asVoid(RigPath.load({ pack: packDirOf(env), workspace: layout.root }))

/** The `rig.toml` a new workspace starts with: every key commented out at its default. */
export const TEMPLATE = `# The workspace's configuration. Every key is optional; an exported variable
# of the same meaning wins over the value stated here.

[site]
# The site's port (SIPRIG_SITE_PORT). Default: ${PACK.sitePort}.
# port = ${PACK.sitePort}
# The address the site binds (SIPRIG_SITE_BIND). Default: 127.0.0.1.
# bind = "0.0.0.0"
# The origin every printed link is built under (SIPRIG_SITE_URL). Default: the
# bound address and port, the machine's \`hostname -f\` for a wildcard bind.
# public_url = "http://rig.example.org:${PACK.sitePort}"

[database]
# The result store (DATABASE_URL). Default: ${Layout.databaseUrlOf(PACK)},
# the workspace's own postgres.
# url = "postgresql://siprig@127.0.0.1:${PACK.databasePort}/${PACK.database}"

[cut]
# How the system under test derives the Call-ID of a leg it dials, which joins
# a captured call's legs: none, or counter-prefix (<n>-<base>). Default: none.
# call_id_derivation = "none"

# [campaign.nightly]
# A campaign of this workspace, which the site and an agent's session start by its name.
# Its case files, by their paths and globs from here.
# cases = ["cases/*.ts"]
# Its title on the page. Default: its name.
# title = "Every night"
# The lanes it runs on where a run names none. Default: every lane.
# lanes = ["reference"]

# [mcp]
# This table, even empty, serves /mcp: an AI agent runs code and shell commands here.
# Whoever holds the token has a shell as the site's user. Without the table there is no /mcp.
# How long a session keeps a lane that no run uses. Default: "4h".
# lane_idle = "4h"
# How long a session stays with no call and nothing running. Default: "8h".
# session_idle = "8h"
# The file of the token, relative to this one or absolute, made when the site starts.
# token_file = ".siprig/mcp-token"
`

export * as BaseWorkspace from "./base-workspace.ts"
