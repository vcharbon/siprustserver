/**
 * The base's LAUNCHER on the corpus route (`@sip/corpus` `Launcher`): each
 * job kind the base composes runs its own entry point of this package under
 * its `tsx`, by path, so a pack's binary of the same name on the `PATH` never
 * stands in for it; a kind the base composes no entry point for is refused
 * by name. A campaign job is the one exception: it runs the pack's own
 * campaign verb where the pack ships one ({@link campaignEntryOf}), as the
 * wrapper's verb `campaign` does, else the base's campaign run. A launched
 * job runs in the base's tree.
 */
import { Launcher } from "@sip/corpus"
import type * as Pack from "@sip/rig/pack"
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as path from "node:path"
import { fileURLToPath } from "node:url"

/** This package's directory: the one its entry points and its `tsx` are under. */
export const PACKAGE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")

/** The `tsx` this package's entry points run under. */
export const TSX = path.join(PACKAGE, "node_modules", ".bin", "tsx")

/** The entry point of each job kind the base composes: its module under `src/`, then the words before the job's own arguments. */
export const ENTRIES: Partial<Record<Launcher.JobKind, readonly [string, ...ReadonlyArray<string>]>> = {
  replay: ["replay-cli.ts"],
  ingest: ["source-cli.ts", "add"],
  cut: ["cut-cli.ts"],
  retire: ["retire-cli.ts"],
  delete: ["delete-cli.ts"],
  inbox: ["inbox-cli.ts"],
  fuzz: ["fuzz-cli.ts"]
}

/** The command a pack's own campaign verb is, in the directory of its image's binaries. */
export const CAMPAIGN_VERB = "siprig-campaign"

/** The pack a launcher serves: its directory and its manifest. */
export interface Served {
  readonly dir: string
  readonly manifest: Pack.Pack
}

/** Whether `file` is a file this process may execute. */
const executable = (file: string): boolean => {
  try {
    fs.accessSync(file, fs.constants.X_OK)
    return fs.statSync(file).isFile()
  } catch {
    return false
  }
}

/**
 * The command line of a campaign job of `pack`, `run` its last word: the
 * pack's {@link CAMPAIGN_VERB} where the directory its manifest's `[image]
 * binaries` names holds it executable, by path; else the base's campaign run
 * (`campaign-cli.ts`) under its `tsx`, as with no pack.
 */
export const campaignEntryOf = (pack: Served | undefined): ReadonlyArray<string> => {
  const binaries = pack?.manifest.image?.binaries
  const own = pack === undefined || binaries === undefined ? undefined : path.resolve(pack.dir, binaries, CAMPAIGN_VERB)
  return own !== undefined && executable(own) ? [own, "run"] : [TSX, path.join(PACKAGE, "src", "campaign-cli.ts"), "run"]
}

/** The command line of `kind`'s entry point for `pack`, or its refusal. */
export const entryOf = (kind: Launcher.JobKind, pack?: Served) => {
  if (kind === "campaign") return Effect.sync(() => campaignEntryOf(pack))
  const entry = ENTRIES[kind]
  if (entry === undefined) return Effect.fail(new Launcher.LaunchUnstated({ kind }))
  const [module, ...words] = entry
  return Effect.succeed([TSX, path.join(PACKAGE, "src", module), ...words])
}

/** The base's launcher for `pack`, its jobs run in `cwd`. */
export const layerOf = (cwd: string, pack?: Served) =>
  Launcher.layerWith({ entry: (kind) => entryOf(kind, pack), cwd, seedIds: "the base freezes no case id" })

export * as BaseLauncher from "./base-launcher.ts"
