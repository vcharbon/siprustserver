/** The files of the modules that serve a session of the base's site: its runs, its jobs, then the pack's own where its manifest names one (`[modules] session`). */
import type * as Pack from "@sip/rig/pack"
import * as path from "node:path"
import { fileURLToPath } from "node:url"

const OWN = ["./base-session-module.ts", "./base-job-module.ts"].map((file) => fileURLToPath(new URL(file, import.meta.url)))

/** Those over `pack`, or with no pack. */
export const sessionModulesOf = (pack: { readonly dir: string; readonly manifest: Pack.Pack } | undefined): ReadonlyArray<string> => {
  const named = pack?.manifest.modules?.session
  return pack === undefined || named === undefined ? OWN : [...OWN, path.resolve(pack.dir, named)]
}
