/** A module that a session offers by its name, read as text: what it is for, and the declarations it exports with their doc comments. */
import ts from "typescript"
import { OPTIONS } from "./session-files.ts"
import type { OfferedPackage } from "./session-module.ts"
import { packageOf } from "./workspace-imports.ts"

export interface ModuleText {
  readonly name: string
  /** Its own doc comment, on one line; empty where it does not resolve. */
  readonly summary: string
  /** What it exports, made when it is asked for. */
  readonly declarations: () => string
}

const EMITTED: ts.CompilerOptions = { ...OPTIONS, noEmit: false, declaration: true, emitDeclarationOnly: true }

/** The doc comment that opens the file `text`. */
const HEAD = /^\s*\/\*\*[\s\S]*?\*\/\s*/

/** A private member of a class, which no importer reads. */
const PRIVATE_MEMBER = /^ {4}private .*\n/gm

/** The declarations of `file` as its importer reads them, its own doc comment left out. */
const declarationsOf = (file: string): string => {
  const program = ts.createProgram([file], EMITTED)
  let emitted = ""
  program.emit(program.getSourceFile(file), (_, text) => {
    emitted = text
  }, undefined, true)
  return emitted.replace(HEAD, "").replace(PRIVATE_MEMBER, "").trim()
}

const summaryOf = (text: string): string => (HEAD.exec(text)?.[0] ?? "").replace(/^\s*\/\*\*|\*\/\s*$/g, "").replace(/^\s*\* ?/gm, "").replace(/\s+/g, " ").trim()

/** The modules among `packages`, those offered by a name of their own and not with their package. */
export const moduleTexts = (packages: ReadonlyArray<OfferedPackage>): ReadonlyArray<ModuleText> =>
  packages.filter(({ name }) => name !== packageOf(name)).map(({ from, name }) => {
    const file = ts.resolveModuleName(name, from, OPTIONS, ts.sys).resolvedModule?.resolvedFileName
    return {
      name,
      summary: summaryOf(file === undefined ? "" : ts.sys.readFile(file) ?? ""),
      declarations: () => (file === undefined ? "It does not resolve." : declarationsOf(file))
    }
  })
