/**
 * The files a session's TypeScript is read from: the virtual module of each
 * call at the workspace's root, the workspace's files as they stand now, and
 * everything else (the compiler's library, the packages) once. A package the
 * session offers resolves from the module that offers it.
 */
import { createHash } from "node:crypto"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import ts from "typescript"
import type { OfferedPackage } from "./session-module.ts"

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

export class SessionFiles {
  readonly host: ts.CompilerHost
  readonly #cells = new Map<string, ts.SourceFile>()
  readonly #read = new Map<string, ts.SourceFile | undefined>()
  /** What each workspace file and call imports of the workspace, as last resolved. */
  readonly #imports = new Map<string, Set<string>>()

  constructor(readonly workspace: string, readonly packages: ReadonlyArray<OfferedPackage>) {
    const base = ts.createCompilerHost(OPTIONS, true)
    this.host = {
      ...base,
      getCurrentDirectory: () => workspace,
      fileExists: (file) => this.#cells.has(file) || base.fileExists(file),
      readFile: (file) => this.#cells.get(file)?.text ?? base.readFile(file),
      getSourceFile: (file, version) => this.#cells.get(file) ?? this.#sourceOf(file, version, base),
      resolveModuleNameLiterals: (literals, containing, redirected, options) =>
        literals.map((literal) => this.#resolved(literal.text, containing, redirected, options))
    }
  }

  /** Where the module of call `number` stands: 0 is what the session offers. */
  cell(number: number): string {
    return path.join(this.workspace, `__r${number}.ts`)
  }

  put(number: number, text: string): string {
    const file = this.cell(number)
    this.#cells.set(file, ts.createSourceFile(file, text, ts.ScriptTarget.ESNext, true))
    return file
  }

  drop(number: number): void {
    this.#cells.delete(this.cell(number))
  }

  /** The workspace's files `file` reaches through its imports, no call's module among them. */
  reachedFrom(file: string): ReadonlySet<string> {
    const seen = new Set<string>()
    const visit = (at: string): void => {
      for (const next of this.#imports.get(at) ?? []) {
        if (seen.has(next) || this.#cells.has(next)) continue
        seen.add(next)
        visit(next)
      }
    }
    visit(file)
    return seen
  }

  /** The version of the workspace file `file`: a hash of its text and of every workspace file it reaches. */
  versionOf(file: string): string {
    const hash = createHash("sha256")
    for (const one of [...new Set([file, ...this.reachedFrom(file)])].sort()) hash.update(`${one}\0${this.#read.get(one)?.text ?? ""}\0`)
    return hash.digest("hex").slice(0, 16)
  }

  /** The workspace file `specifier` names in `containing`, undefined where it is none. */
  workspaceFile(specifier: string, containing: string): string | undefined {
    const file = this.#resolved(specifier, containing, undefined, OPTIONS).resolvedModule?.resolvedFileName
    return file !== undefined && inWorkspace(this.workspace, file) ? file : undefined
  }

  #sourceOf(file: string, version: ts.ScriptTarget | ts.CreateSourceFileOptions, base: ts.CompilerHost): ts.SourceFile | undefined {
    const known = this.#read.get(file)
    if (!inWorkspace(this.workspace, file)) {
      if (!this.#read.has(file)) this.#read.set(file, base.getSourceFile(file, version))
      return this.#read.get(file)
    }
    const text = base.readFile(file)
    this.#imports.delete(file)
    if (known?.text !== text) this.#read.set(file, text === undefined ? undefined : ts.createSourceFile(file, text, version, true))
    return this.#read.get(file)
  }

  #resolved(
    specifier: string,
    containing: string,
    redirected: ts.ResolvedProjectReference | undefined,
    options: ts.CompilerOptions
  ): ts.ResolvedModuleWithFailedLookupLocations {
    const local = inWorkspace(this.workspace, containing)
    const offered = local ? this.packages.find((one) => one.name === packageOf(specifier)) : undefined
    const answer = ts.resolveModuleName(specifier, offered?.from ?? containing, options, this.host, undefined, redirected)
    const file = answer.resolvedModule?.resolvedFileName
    if (local && file !== undefined && inWorkspace(this.workspace, file)) {
      this.#imports.set(containing, (this.#imports.get(containing) ?? new Set()).add(file))
    }
    return answer
  }
}
