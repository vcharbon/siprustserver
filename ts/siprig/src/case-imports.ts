/**
 * What a case file imports by name outside a session, the names a session
 * offers (`@sip/session/workspace-imports`): `effect`, the case form
 * `@sip/basic-case`, and each module the pack declares (`pack.toml`
 * `[modules] imports`). In a file of the workspace each leads to the one
 * offered, then to what the workspace itself has of that name, a package or
 * an alias, and one that names nothing is refused with those offered. A case
 * source elsewhere, a pack's, keeps its own dependencies and finds there what
 * it lacks.
 */
import type { OfferedPackage } from "@sip/session"
import { GENERAL, inWorkspace, isNotFound, offeredIn, orElse, packageOf } from "@sip/session/workspace-imports"
import * as fs from "node:fs"
import { createRequire, findPackageJSON, isBuiltin, registerHooks, type ResolveFnOutput, type ResolveHookContext, type ResolveHookSync } from "node:module"
import * as path from "node:path"
import { fileURLToPath, pathToFileURL } from "node:url"

/** What the base offers with the modules `imports` of its pack. */
export const offeredWith = (imports: ReadonlyArray<OfferedPackage>): ReadonlyArray<OfferedPackage> => [
  { name: "@sip/basic-case", from: fileURLToPath(import.meta.url) },
  ...imports
]

/** Whether a package of the directories above `parent` answers `specifier`. */
const isHeld = (specifier: string, parent: string): boolean => {
  try {
    return findPackageJSON(specifier, parent) !== undefined
  } catch {
    return false
  }
}

/** The directories of `NODE_PATH`, where the script that starts the rig names the rig's own packages. */
const RIGS = (process.env["NODE_PATH"] ?? "").split(path.delimiter).filter((dir) => dir !== "")

/** Whether `url`, which `specifier` leads to, is of a package that only the rig has. */
const isRigs = (specifier: string, url: string): boolean =>
  RIGS.map((dir) => path.join(dir, packageOf(specifier)!)).some((dir) => fs.existsSync(dir) && url.startsWith(`${pathToFileURL(fs.realpathSync(dir)).href}/`))

/** What `specifier` names from the module at `from`. Node looks a `require` up from the module that calls it, whatever `parentURL` states, so one is resolved here. */
const offered = (from: string, specifier: string, context: ResolveHookContext, next: Parameters<ResolveHookSync>[2]): ResolveFnOutput =>
  context.conditions.includes("require")
    ? { url: pathToFileURL(createRequire(from).resolve(specifier)).href, shortCircuit: true }
    : next(specifier, { ...context, parentURL: pathToFileURL(from).href })

/**
 * Offers the pack's modules `imports`, and what is offered beside them, to
 * every module loaded from now on; `workspace` is the workspace's root. A
 * second lookup states its importer again: node writes that of the first into
 * the `context` it was given.
 */
export const offerImports = (workspace: string | undefined, imports: ReadonlyArray<OfferedPackage>): void => {
  const root = workspace === undefined ? undefined : fs.realpathSync(workspace)
  const packages = [...GENERAL, ...offeredWith(imports)]
  const refusal = (specifier: string) => new Error(`Cannot find ${specifier}. A case file imports by name ${packages.map(({ name }) => name).join(", ")} and node's own modules`)
  registerHooks({
    resolve: (specifier, context, next) => {
      const parent = context.parentURL
      if (parent?.startsWith("file:") !== true || parent.includes("/node_modules/") || packageOf(specifier) === undefined || isBuiltin(specifier)) {
        return next(specifier, context)
      }
      const from = offeredIn(packages, specifier)?.from
      if (root !== undefined && inWorkspace(root, fileURLToPath(parent.replace(/\?.*$/, "")))) {
        const own = () => {
          const held = isHeld(specifier, parent)
          try {
            const found = next(specifier, { ...context, parentURL: parent })
            if (held || !isRigs(specifier, found.url)) return found
          } catch (error) {
            if (!isNotFound(error) || (from === undefined && held)) throw error
          }
          throw refusal(specifier)
        }
        return from === undefined ? own() : orElse(() => offered(from, specifier, context, next), own)
      }
      if (from !== undefined && !isHeld(specifier, parent)) return offered(from, specifier, context, next)
      return next(specifier, context)
    }
  })
}
