/**
 * The base's LAUNCHER on the corpus route (`@sip/corpus` `Launcher`): each
 * job kind the base composes runs its own entry point of this package under
 * its `tsx`, by path, so a pack's binary of the same name on the `PATH` never
 * stands in for it; a kind the base composes no entry point for is refused
 * by name. A launched job runs in the base's tree.
 */
import { Launcher } from "@sip/corpus"
import * as Effect from "effect/Effect"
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
  inbox: ["inbox-cli.ts"]
}

/** The command line of `kind`'s entry point, or its refusal. */
export const entryOf = (kind: Launcher.JobKind) => {
  const entry = ENTRIES[kind]
  if (entry === undefined) return Effect.fail(new Launcher.LaunchUnstated({ kind }))
  const [module, ...words] = entry
  return Effect.succeed([TSX, path.join(PACKAGE, "src", module), ...words])
}

/** The base's launcher, its jobs run in `cwd`. */
export const layerOf = (cwd: string) =>
  Launcher.layerWith({ entry: entryOf, cwd, seedIds: "the base freezes no case id" })

export * as BaseLauncher from "./base-launcher.ts"
