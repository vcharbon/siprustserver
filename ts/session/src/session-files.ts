/**
 * The files a session's TypeScript is read from: the virtual module of each
 * call at the workspace's root, the workspace's files, and everything else
 * (the compiler's library, the packages) once. An import of a workspace file
 * leads a call's module to the snapshot of that file taken when the call was
 * checked, for as long as the session lasts. A package the session offers
 * resolves from the module that offers it.
 */
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import ts from "typescript"
import type { OfferedPackage } from "./session-module.ts"
import { type Snapshot, Snapshots } from "./snapshots.ts"

export const OPTIONS: ts.CompilerOptions = {
  target: ts.ScriptTarget.ESNext,
  module: ts.ModuleKind.ESNext,
  moduleResolution: ts.ModuleResolutionKind.Bundler,
  lib: ["lib.esnext.d.ts"],
  types: ["node"],
  typeRoots: [fileURLToPath(new URL("../node_modules/@types", import.meta.url))],
  strict: true,
  noEmit: true,
  skipLibCheck: true,
  isolatedModules: true,
  allowImportingTsExtensions: true
}

/** Whether `file` is one of the workspace at `root`, no package's. */
export const inWorkspace = (root: string, file: string): boolean => {
  const relative = path.relative(root, file)
  return !(relative.startsWith("..") || path.isAbsolute(relative) || relative.split(path.sep).includes("node_modules"))
}

/** The package a bare specifier names; undefined for a relative one, a path and a URL. */
export const packageOf = (specifier: string): string | undefined => {
  if (/^[./]|^\w+:/.test(specifier)) return undefined
  const [scope, name] = specifier.split("/")
  return scope!.startsWith("@") ? `${scope}/${name}` : scope
}

const extensionOf = (file: string): string => /\.d\.[cm]?ts$/.exec(file)?.[0] ?? path.extname(file)

export class SessionFiles {
  readonly host: ts.CompilerHost
  readonly snapshots: Snapshots
  readonly #cells = new Map<string, ts.SourceFile>()
  /** The snapshots each call's module imports, by specifier. */
  readonly #imports = new Map<string, Map<string, Snapshot>>()
  readonly #read = new Map<string, ts.SourceFile | undefined>()

  constructor(readonly workspace: string, readonly packages: ReadonlyArray<OfferedPackage>) {
    const base = ts.createCompilerHost(OPTIONS, true)
    this.snapshots = new Snapshots(workspace, (specifier, containing) => this.#workspaceFile(this.#found(specifier, containing)))
    this.host = {
      ...base,
      getCurrentDirectory: () => workspace,
      fileExists: (file) => this.#cells.has(file) || base.fileExists(file),
      readFile: (file) => this.#cells.get(file)?.text ?? base.readFile(file),
      getSourceFile: (file, version) => this.#cells.get(file) ?? this.#sourceOf(file, version, base),
      resolveModuleNameLiterals: (literals, containing) => literals.map((literal) => this.#resolved(literal.text, containing))
    }
  }

  /** Where the module of call `number` stands: 0 is what the session offers. */
  cell(number: number): string {
    return path.join(this.workspace, `__r${number}.ts`)
  }

  put(number: number, text: string): string {
    const file = this.cell(number)
    this.#cells.set(file, ts.createSourceFile(file, text, ts.ScriptTarget.ESNext, true))
    this.#imports.set(file, new Map())
    return file
  }

  drop(number: number): void {
    this.#cells.delete(this.cell(number))
    this.#imports.delete(this.cell(number))
  }

  /** The workspace file that `specifier` leads the call's module `cell` to, once a program has read it. */
  importedBy(cell: string, specifier: string): Snapshot | undefined {
    return this.#imports.get(cell)?.get(specifier)
  }

  /** The workspace file `specifier` names in the workspace file `containing`, as it stands now. */
  standing(specifier: string, containing: string): Snapshot | undefined {
    const file = this.#workspaceFile(this.#found(specifier, containing))
    return file === undefined ? undefined : this.snapshots.take(file)
  }

  #sourceOf(file: string, version: ts.ScriptTarget | ts.CreateSourceFileOptions, base: ts.CompilerHost): ts.SourceFile | undefined {
    if (!this.#read.has(file)) {
      const snapshot = this.snapshots.named(file)
      this.#read.set(file, snapshot === undefined ? base.getSourceFile(Snapshots.shown(file), version) : ts.createSourceFile(file, snapshot.text, version, true))
    }
    return this.#read.get(file)
  }

  #found(specifier: string, containing: string): ts.ResolvedModuleWithFailedLookupLocations {
    const offered = inWorkspace(this.workspace, containing) ? this.packages.find((one) => one.name === packageOf(specifier)) : undefined
    return ts.resolveModuleName(specifier, offered?.from ?? containing, OPTIONS, this.host)
  }

  #workspaceFile({ resolvedModule }: ts.ResolvedModuleWithFailedLookupLocations): string | undefined {
    const file = resolvedModule?.resolvedFileName
    return file !== undefined && !this.#cells.has(file) && inWorkspace(this.workspace, file) ? file : undefined
  }

  #resolved(specifier: string, containing: string): ts.ResolvedModuleWithFailedLookupLocations {
    const importer = this.snapshots.named(containing)
    const imports = importer?.imports ?? this.#imports.get(containing)
    const known = imports?.get(specifier)
    if (known !== undefined) return this.#leadingTo(known)
    const found = this.#found(specifier, importer?.file ?? containing)
    const file = imports === undefined ? undefined : this.#workspaceFile(found)
    if (file === undefined) return found
    const snapshot = this.snapshots.take(file)
    this.#imports.get(containing)?.set(specifier, snapshot)
    return this.#leadingTo(snapshot)
  }

  #leadingTo(snapshot: Snapshot): ts.ResolvedModuleWithFailedLookupLocations {
    const resolvedModule: ts.ResolvedModuleFull = {
      resolvedFileName: this.snapshots.nameOf(snapshot),
      extension: extensionOf(snapshot.file),
      isExternalLibraryImport: false
    }
    return { resolvedModule }
  }
}
