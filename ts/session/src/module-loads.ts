/**
 * The modules a session's code imports, loaded in its process. A file of the
 * workspace is the one the checker read for the same import, an ES module
 * whatever its directory says, imported at its version: an unchanged file is
 * the module already loaded, a changed one is read again. A package the
 * session offers, imported by its code or by a file of the workspace, resolves
 * from the module that offers it.
 */
import * as fs from "node:fs"
import { registerHooks } from "node:module"
import { fileURLToPath, pathToFileURL } from "node:url"
import * as vm from "node:vm"
import ts from "typescript"
import { inWorkspace, packageOf } from "./session-files.ts"
import type { OfferedPackage } from "./session-module.ts"

/** One session's workspace, as the resolve hook reads it. */
export interface Workspace {
  readonly root: string
  readonly packages: ReadonlyArray<OfferedPackage>
  /** The version of a file of the workspace: another one once the file, or a file it imports, has changed. */
  readonly versionOf: (file: string) => string
  /** The file of the workspace that `specifier` names in the file `containing`. */
  readonly fileAt: (specifier: string, containing: string) => string | undefined
}

/** The scheme a session's own code imports an offered package by, then the workspace's root and the specifier. */
const OFFERED = "session-offered:"

/** Node's own `import()`, which a test runner does not take over. */
const load = vm.compileFunction("return import(url)", ["url"], {
  importModuleDynamically: vm.constants.USE_MAIN_CONTEXT_DEFAULT_LOADER
}) as (url: string) => Promise<Readonly<Record<string, unknown>>>

const workspaces = new Map<string, Workspace>()
let registered = false

const holding = (file: string): Workspace | undefined => [...workspaces.values()].find((one) => inWorkspace(one.root, file))

const fileOf = (url: string | undefined): string | undefined => url?.startsWith("file:") === true ? fileURLToPath(url.replace(/\?.*$/, "")) : undefined

const offeredBy = (workspace: Workspace | undefined, specifier: string): string | undefined => {
  const from = workspace?.packages.find((one) => one.name === packageOf(specifier))?.from
  return from === undefined ? undefined : pathToFileURL(from).href
}

const urlOf = (workspace: Workspace, file: string): string => `${pathToFileURL(file).href}?version=${workspace.versionOf(file)}`

/** The specifier a session's own code imports, with the workspace it stands in; undefined for an import of a module. */
const askedByCode = (asked: string): { readonly workspace: Workspace | undefined; readonly specifier: string } | undefined => {
  if (!asked.startsWith(OFFERED)) return undefined
  const [root, specifier] = JSON.parse(asked.slice(OFFERED.length)) as [string, string]
  return { workspace: workspaces.get(root), specifier }
}

const COMPILED: ts.CompilerOptions = { target: ts.ScriptTarget.ESNext, module: ts.ModuleKind.ESNext, inlineSourceMap: true, inlineSources: true }

const register = (): void => {
  if (registered) return
  registered = true
  registerHooks({
    resolve: (asked, context, next) => {
      const parent = fileOf(context.parentURL)
      const { specifier, workspace } = askedByCode(asked) ?? { specifier: asked, workspace: parent === undefined ? undefined : holding(parent) }
      if (workspace === undefined) return next(specifier, context)
      const from = offeredBy(workspace, specifier)
      if (from !== undefined) return next(specifier, { ...context, parentURL: from })
      const file = parent === undefined ? undefined : workspace.fileAt(specifier, parent)
      return file === undefined ? next(specifier, context) : { url: urlOf(workspace, file), format: "module", shortCircuit: true }
    },
    load: (url, context, next) => {
      const file = fileOf(url)
      if (file === undefined || !/\.ts$/.test(file) || holding(file) === undefined) return next(url, context)
      const { outputText } = ts.transpileModule(fs.readFileSync(file, "utf8"), { compilerOptions: COMPILED, fileName: file })
      return { format: "module", source: outputText, shortCircuit: true }
    }
  })
}

/** `workspace` served from now on; the answer ends that. */
export const serve = (workspace: Workspace): () => void => {
  register()
  workspaces.set(workspace.root, workspace)
  return () => workspaces.delete(workspace.root)
}

/** The module `specifier` names in the code of the session at `workspace`, where the checker found it at `file`. */
export const loaded = (workspace: Workspace, specifier: string, file: string | undefined): Promise<Readonly<Record<string, unknown>>> => {
  if (file !== undefined) return load(urlOf(workspace, file))
  return load(packageOf(specifier) === undefined || offeredBy(workspace, specifier) === undefined
    ? specifier
    : `${OFFERED}${JSON.stringify([workspace.root, specifier])}`)
}
