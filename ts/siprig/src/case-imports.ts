/**
 * What a case file imports by name outside a session, the names a session
 * offers (`@sip/session/workspace-imports`): `effect`, the case form
 * `@sip/basic-case`, and each module the pack declares (`pack.toml`
 * `[modules] imports`). In a file of the workspace each leads to the one
 * offered, and a package that is neither offered nor the workspace's own is
 * refused with those offered. A case source elsewhere, a pack's, keeps its own
 * dependencies and finds there what it lacks.
 */
import type { OfferedPackage } from "@sip/session"
import { GENERAL, inWorkspace, offeredIn, packageOf } from "@sip/session/workspace-imports"
import * as fs from "node:fs"
import { createRequire, findPackageJSON, isBuiltin, registerHooks, type ResolveFnOutput, type ResolveHookContext, type ResolveHookSync } from "node:module"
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

/** What `specifier` names from the module at `from`. Node looks a `require` up from the module that calls it, whatever `parentURL` states, so one is resolved here. */
const offered = (from: string, specifier: string, context: ResolveHookContext, next: Parameters<ResolveHookSync>[2]): ResolveFnOutput =>
  context.conditions.includes("require")
    ? { url: pathToFileURL(createRequire(from).resolve(specifier)).href, shortCircuit: true }
    : next(specifier, { ...context, parentURL: pathToFileURL(from).href })

/** Offers the pack's modules `imports`, and what is offered beside them, to every module loaded from now on; `workspace` is the workspace's root. */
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
        if (from !== undefined) return offered(from, specifier, context, next)
        if (!isHeld(specifier, parent)) throw refusal(specifier)
        return next(specifier, context)
      }
      if (from !== undefined && !isHeld(specifier, parent)) return offered(from, specifier, context, next)
      return next(specifier, context)
    }
  })
}
