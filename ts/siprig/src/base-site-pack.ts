/**
 * The base's SITE PACK (`@sip/site` `site-pack.ts`) for a pack that ships no
 * site of its own: the pack manifest's title, the base's lab facts over its
 * workspace (`base-workspace.ts`), the lanes it is given (`base-site-catalog.ts`),
 * its first lane the default, the campaigns of its manifest and of its
 * workspace (`base-campaigns.ts`), each startable on every lane, no rule, and the base's corpus
 * commands (`siprig-job`, `siprig-cut`, `siprig-source add` for a drop outside
 * a workspace). A replay the site starts on a lane whose file states a
 * `site_refusal` is refused with it (a capture's, a triage row's); every other
 * refusal hook answers none: a pack with tags, levels or rules states them in
 * its own site.
 */
import type { LabPack } from "@sip/lab-host"
import type { LaneCatalog } from "@sip/rig"
import type { SitePack } from "@sip/site/site-pack"
import type { Campaigns } from "@sip/workspace"
import * as Effect from "effect/Effect"
import type * as FileSystem from "effect/FileSystem"
import * as Result from "effect/Result"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { BaseLauncher } from "./base-launcher.ts"
import { apply, of, PACK as WORKSPACE } from "./base-workspace.ts"

/** The tree this package is part of: the base's checkout, or the image's install of it. */
export const CHECKOUT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..")

/** The base's lab: its checkout, the `SIPRIG_*` variables, roots under the checkout unless the workspace states them. */
export const LAB: LabPack.LabPack = {
  checkout: CHECKOUT,
  sipTree: CHECKOUT,
  workspace: WORKSPACE,
  binaries: { variable: WORKSPACE.variables.binDir, root: CHECKOUT },
  variables: { userSession: "SIPRIG_USER_SESSION", environment: "SIPRIG_ENV" },
  roots: {
    corpus: path.join(CHECKOUT, "rig-work", "corpus"),
    sessions: path.join(CHECKOUT, "rig-work", "runs"),
    census: path.join(CHECKOUT, "rig-work", "census"),
    registry: path.join(CHECKOUT, "rig-work", "registry.json"),
    bench: path.join(CHECKOUT, "rig-work", "bench")
  },
  locksUnder: path.join("siprig", "locks"),
  interpreter: { wrapper: "", memoryVariable: "REPLAY_MEMORY_MAX", ledgerVariable: "SIPRIG_LEDGER_DIR" },
  buildScope: { memoryMax: "3G", properties: [] },
  buildScoped: () => ({})
}

/** The session tree `env` names, where a run's bundles and the records of the jobs are: its workspace's, else its own variable's, else the checkout's. */
export const sessionsOf = (env: NodeJS.ProcessEnv): string => of(env)?.runs ?? env[WORKSPACE.variables.sessions] ?? LAB.roots.sessions

/** What a page shows where it names a command the base ships none of. */
const NONE = "(none: this pack ships no such command)"

/** The source command a drop outside a workspace runs: the base's `siprig-source add`, by path under its `tsx`. */
export const ingestOf = (repoRoot: string) => ({
  command: BaseLauncher.TSX,
  args: [path.join(BaseLauncher.PACKAGE, "src", "source-cli.ts"), "add"],
  cwd: repoRoot
})

/** Why a pack declaring no campaign runs none from its site. */
const NO_CAMPAIGN = "the base runs no campaign: a pack's site states its lanes"

/** What `/llms.txt` says the pack runs beside its lanes: its declared campaigns, else none. */
const runsLine = (campaigns: ReadonlyArray<Campaigns.Base>): string =>
  campaigns.length === 0
    ? "with no campaign or rule of its own."
    : `its campaigns ${campaigns.map((one) => one.name).join(", ")} startable from the Campaign page, no rule of its own.`

/**
 * The site pack titled `title` over `lanes`, offering the start of each
 * campaign of `defined` (`base-campaigns.ts`), read at each request, on every
 * lane; with none, no start and no campaign but those the store holds.
 * `campaigns` are those there as the site starts, which `/llms.txt` names.
 */
export const packOf = (
  title: string,
  lanes: LaneCatalog.Catalog,
  campaigns: ReadonlyArray<Campaigns.Base> = [],
  defined: Effect.Effect<ReadonlyArray<Campaigns.Base>, string, FileSystem.FileSystem> = Effect.succeed(campaigns)
): SitePack.Pack => ({
  title,
  lab: LAB,
  applyEnv: (_repo, env) => Effect.asVoid(Effect.mapError(apply(env), (refused) => ({ reason: refused.reason }))),
  defaultLane: lanes.lanes[0]?.id ?? "",
  jobCommand: "siprig-job",
  ingestOf,
  linkBase: { variable: "SIPRIG_LINK_BASE", of: (stated) => Result.succeed(stated?.replace(/\/+$/, "")) },
  lanes,
  simulatedSut: "the plain replay binary's B2BUA worker, routing every call to the cell's egress",
  laneRefusal: (lane) => Effect.succeed(lane.loaded.lane.site_refusal ?? null),
  levelRefusal: () => Effect.succeed(null),
  censusRefusal: () => Effect.succeed(null),
  triage: {
    forms: { capture: "a capture file", case: "a case id", run: "a run directory", cell: "a cell directory" },
    cut: "siprig-cut",
    ruleHits: NONE,
    offTier: NONE
  },
  campaigns: {
    sides: ["sut"],
    saidLabel: "the decision said",
    saidLog: "decision-log",
    defaultName: "default",
    lanePrefix: "",
    familyOf: (ref) => ref.split("/")[0] ?? ref,
    defined: () => Effect.mapError(defined, (reason) => ({ reason })),
    tags: () => Effect.succeed({ file: "", tags: {}, tagCases: [] }),
    levels: () => Effect.succeed({ default: "standard", levels: ["standard"] }),
    refusal: () => Effect.map(Effect.orElseSucceed(defined, () => campaigns), (now) => now.length === 0 ? () => NO_CAMPAIGN : () => null)
  },
  sutLogs: [],
  routingLineOf: () => [],
  roster: Effect.succeed([]),
  llms: {
    summary: [
      `${title}: a pack of siprig, the base's site over the pack's lanes (${lanes.lanes.map((lane) => lane.id).join(", ") || "none"}), ` +
        runsLine(campaigns)
    ],
    sampleCase: "",
    sampleCapture: "",
    sampleCall: "",
    sampleLane: ""
  }
})

export * as BaseSitePack from "./base-site-pack.ts"
