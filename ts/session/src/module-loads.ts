/**
 * The modules a session's code imports, loaded in its process. A file of the
 * workspace is the snapshot the checker read for the same import, an ES module
 * whatever its directory says, or JSON: one snapshot is one module, so an
 * unchanged file is the module already loaded. A package the session offers,
 * imported by its code or by a file of the workspace, resolves from the module
 * that offers it, and what it lacks, as any other one, from the workspace.
 */
import { registerHooks } from "node:module"
import * as path from "node:path"
import { fileURLToPath, pathToFileURL } from "node:url"
import * as vm from "node:vm"
import ts from "typescript"
import type { OfferedPackage } from "./session-module.ts"
import type { Snapshot } from "./snapshots.ts"
import { inWorkspace, offeredIn, orElse } from "./workspace-imports.ts"

/** One session's workspace, as the resolve hook reads it. */
export interface Workspace {
  readonly root: string
  readonly packages: ReadonlyArray<OfferedPackage>
  /** The snapshot of `file` at `version`, where the checker took one. */
  readonly snapshotAt: (file: string, version: string) => Snapshot | undefined
  /** The file of the workspace that `specifier` names in the file `containing`, as it stands now. */
  readonly standing: (specifier: string, containing: string) => Snapshot | undefined
}

/** The scheme a session's own code imports what is no workspace file by, then the workspace's root and the specifier. */
const ASKED = "session-asked:"

/** Node's own `import()`, which a test runner does not take over. */
const load = vm.compileFunction("return import(url)", ["url"], {
  importModuleDynamically: vm.constants.USE_MAIN_CONTEXT_DEFAULT_LOADER
}) as (url: string) => Promise<Readonly<Record<string, unknown>>>

const workspaces = new Map<string, Workspace>()
let registered = false

const holding = (file: string): Workspace | undefined => [...workspaces.values()].find((one) => inWorkspace(one.root, file))

const fileOf = (url: string | undefined): string | undefined => url?.startsWith("file:") === true ? fileURLToPath(url.replace(/\?.*$/, "")) : undefined

const offeredBy = (workspace: Workspace | undefined, specifier: string): string | undefined => {
  const from = offeredIn(workspace?.packages ?? [], specifier)?.from
  return from === undefined ? undefined : pathToFileURL(from).href
}

const urlOf = ({ file, runs, version }: Snapshot): string => `${pathToFileURL(runs ?? file).href}?version=${version}`

/** Where the specifiers of the code of the session at `root` resolve from. */
const codeAt = (root: string): string => pathToFileURL(path.join(root, "code.ts")).href

/** The snapshot a module's URL names. */
const snapshotOf = (url: string | undefined): Snapshot | undefined => {
  const file = fileOf(url)
  const version = /\?version=(\w+)$/.exec(url ?? "")?.[1]
  return file === undefined || version === undefined ? undefined : holding(file)?.snapshotAt(file, version)
}

const isJson = ({ file }: Snapshot): boolean => file.endsWith(".json")

/** Where the resolve hook leads an import of `snapshot`: JSON is given the attribute it needs where the import states none. */
const leadingTo = (snapshot: Snapshot) =>
  isJson(snapshot)
    ? { url: urlOf(snapshot), format: "json", importAttributes: { type: "json" }, shortCircuit: true }
    : { url: urlOf(snapshot), format: "module", shortCircuit: true }

/** The specifier a session's own code imports, with the workspace it stands in; undefined for an import of a module. */
const askedByCode = (asked: string): { readonly root: string; readonly workspace: Workspace | undefined; readonly specifier: string } | undefined => {
  if (!asked.startsWith(ASKED)) return undefined
  const [root, specifier] = JSON.parse(asked.slice(ASKED.length)) as [string, string]
  return { root, workspace: workspaces.get(root), specifier }
}

const COMPILED: ts.CompilerOptions = { target: ts.ScriptTarget.ESNext, module: ts.ModuleKind.ESNext, inlineSourceMap: true, inlineSources: true }

/** Has node resolve and load what `workspaces` serve. A second lookup states its importer again: node writes that of the first into the `context` it was given. */
const register = (): void => {
  if (registered) return
  registered = true
  registerHooks({
    resolve: (asked, context, next) => {
      const itself = snapshotOf(asked)
      if (itself !== undefined) return leadingTo(itself)
      const code = askedByCode(asked)
      if (code !== undefined) {
        const own = () => next(code.specifier, { ...context, parentURL: codeAt(code.root) })
        const from = offeredBy(code.workspace, code.specifier)
        return from === undefined ? own() : orElse(() => next(code.specifier, { ...context, parentURL: from }), own)
      }
      const importer = context.parentURL
      const parent = fileOf(importer)
      const workspace = parent === undefined ? undefined : holding(parent)
      if (workspace === undefined) return next(asked, context)
      const own = () => {
        const imported = parent === undefined ? undefined : snapshotOf(importer)?.imports.get(asked) ?? workspace.standing(asked, parent)
        return imported === undefined ? next(asked, { ...context, parentURL: importer }) : leadingTo(imported)
      }
      const from = offeredBy(workspace, asked)
      return from === undefined ? own() : orElse(() => next(asked, { ...context, parentURL: from }), own)
    },
    load: (url, context, next) => {
      const snapshot = snapshotOf(url)
      if (snapshot !== undefined && isJson(snapshot)) return { format: "json", source: snapshot.text, shortCircuit: true }
      if (snapshot === undefined || snapshot.runs !== undefined || !snapshot.file.endsWith(".ts")) return next(url, context)
      const { outputText } = ts.transpileModule(snapshot.text, { compilerOptions: COMPILED, fileName: snapshot.file })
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

/** The module `specifier` names in the code of the session at `workspace`: `snapshot`, where the checker read it as a workspace file. */
export const loaded = (workspace: Workspace, specifier: string, snapshot: Snapshot | undefined): Promise<Readonly<Record<string, unknown>>> =>
  load(snapshot === undefined ? `${ASKED}${JSON.stringify([workspace.root, specifier])}` : urlOf(snapshot))
