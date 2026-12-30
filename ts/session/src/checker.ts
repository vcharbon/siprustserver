/**
 * The types of a session. Each call is a module of its own that imports the
 * names it mentions from the calls that set them, so a name keeps its type and
 * can be declared again with another.
 */
import * as path from "node:path"
import ts from "typescript"
import type { RejectedError } from "./answer.ts"
import { OPTIONS, packageOf, SessionFiles } from "./session-files.ts"
import type { OfferedPackage, SessionModule } from "./session-module.ts"
import { checkText, positionOf, type Read, RETURN, YIELD } from "./snippet.ts"
import type { SurfaceText } from "./surface-text.ts"

/** The names of Effect's modules every session has without an import. */
export const PRELUDE = ["Effect", "Duration", "Fiber", "Option", "Schedule"] as const

/** A name a call set, as a later call reads it. */
export interface Carried {
  readonly name: string
  /** The call that set it: 0, the session's own functions. */
  readonly cell: number
  readonly assignable: boolean
}

/** A call whose types hold. */
export interface Checked {
  /** The names it declares that are values, and those that are types. */
  readonly values: ReadonlyArray<string>
  readonly types: ReadonlyArray<string>
  /** The workspace file each of its imports reads. */
  readonly files: ReadonlyMap<string, string>
}

/** The line that brings `carried` into a call's module. */
const importLine = ({ assignable, cell, name }: Carried): string =>
  assignable ? `declare let ${name}: typeof import("./__r${cell}").${name}` : `import { ${name} } from "./__r${cell}"`

const offeredText = (modules: ReadonlyArray<{ readonly module: SessionModule; readonly text: SurfaceText }>): string =>
  [
    ...PRELUDE.map((name) => `export * as ${name} from "effect/${name}"`),
    `import type { Effect as __Effect } from "effect/Effect"`,
    `import type { Scope as __Scope } from "effect/Scope"`,
    `export declare const ${YIELD}: <A, E>(effect: __Effect<A, E, __Scope>) => Promise<A>`,
    `export declare const ${RETURN}: (value?: unknown) => unknown`,
    ...modules.flatMap(({ module, text }, index) => [
      `import type { ${module.surface.interface} as __Functions${index} } from ${JSON.stringify(module.surface.file)}`,
      ...text.members.map(({ name }) => `export declare const ${name}: __Functions${index}[${JSON.stringify(name)}]`),
      `export type { ${[...text.types.keys()].join(", ")} } from ${JSON.stringify(module.surface.file)}`
    ])
  ].join("\n")

/** The checker's codes for a name nothing declares. */
const UNKNOWN_NAME = new Set([2304, 2552, 18004, 2503])
const UNKNOWN_MODULE = 2307
const UNASSIGNABLE_ARGUMENT = 2345

/** The errors a rejected call answers at most. */
const ERRORS_SHOWN = 20

export class Checker {
  readonly #files: SessionFiles
  #last: ts.Program | undefined

  constructor(workspace: string, packages: ReadonlyArray<OfferedPackage>, modules: ReadonlyArray<{ readonly module: SessionModule; readonly text: SurfaceText }>) {
    this.#files = new SessionFiles(workspace, packages)
    const errors = this.#diagnosticsOf(this.#files.put(0, offeredText(modules)))
    if (errors.length > 0) throw new Error(`the session's functions do not typecheck: ${errors.map((d) => ts.flattenDiagnosticMessageText(d.messageText, " ")).join("; ")}`)
  }

  /** The names a session starts with. */
  static offered(modules: ReadonlyArray<SurfaceText>): ReadonlyArray<string> {
    return [...PRELUDE, ...modules.flatMap((text) => [...text.members.map(({ name }) => name), ...text.types.keys()])]
  }

  versionOf(file: string): string {
    return this.#files.versionOf(file)
  }

  /** The file of the workspace that `specifier` names in the file `containing`. */
  fileAt(specifier: string, containing: string): string | undefined {
    return this.#files.workspaceFile(specifier, containing)
  }

  /**
   * `snippet` checked as call `number` over the names `carried`; `running`
   * names the call still running that is to set a name nothing else gives.
   */
  check(
    number: number,
    snippet: Read,
    carried: ReadonlyArray<Carried>,
    running: (name: string) => string | undefined
  ): Checked | { readonly errors: ReadonlyArray<RejectedError> } {
    const module = checkText(snippet, [`import { ${YIELD}, ${RETURN} } from "./__r0"`, ...carried.map(importLine)].join("\n"))
    const file = this.#files.put(number, module.text)
    const own = this.#diagnosticsOf(file).map((d) => ({
      ...positionOf(snippet.code, module.originOf(d.start ?? 0)),
      message: this.#messageOf(d, module.text, running)
    }))
    const read = snippet.imports.flatMap(({ at, specifier }) => {
      const name = this.#files.workspaceFile(specifier, file)
      return name === undefined ? [] : [{ specifier, name, at }]
    })
    const errors = [...own, ...read.flatMap(({ at, name }) => this.#errorsIn(name, positionOf(snippet.code, at)))]
    if (errors.length > 0) {
      this.#files.drop(number)
      return { errors: errors.slice(0, ERRORS_SHOWN) }
    }
    return { ...this.#namesOf(file, snippet), files: new Map(read.map(({ name, specifier }) => [specifier, name])) }
  }

  #diagnosticsOf(file: string): ReadonlyArray<ts.Diagnostic> {
    this.#last = ts.createProgram([file], OPTIONS, this.#files.host, this.#last)
    return this.#errorsOf(file)
  }

  #errorsOf(file: string): ReadonlyArray<ts.Diagnostic> {
    const source = this.#last!.getSourceFile(file)
    return [...this.#last!.getSyntacticDiagnostics(source), ...this.#last!.getSemanticDiagnostics(source)]
      .filter((d) => d.category === ts.DiagnosticCategory.Error)
  }

  /** The errors of the workspace file `file` and of those it reaches, at the import that reads it. */
  #errorsIn(file: string, at: { readonly line: number; readonly column: number }): ReadonlyArray<RejectedError> {
    return [file, ...this.#files.reachedFrom(file)].flatMap((one) =>
      this.#errorsOf(one).map((d) => {
        const { character, line } = d.file!.getLineAndCharacterOfPosition(d.start ?? 0)
        const shown = path.relative(this.#files.workspace, one)
        return { ...at, message: `${shown}:${line + 1}:${character + 1}: ${ts.flattenDiagnosticMessageText(d.messageText, "\n")}` }
      })
    )
  }

  #messageOf(d: ts.Diagnostic, text: string, running: (name: string) => string | undefined): string {
    const message = ts.flattenDiagnosticMessageText(d.messageText, "\n")
    const start = d.start ?? 0
    const at = text.slice(start, start + (d.length ?? 0))
    if (UNKNOWN_NAME.has(d.code)) {
      const call = running(at)
      if (call !== undefined) return `\`${at}\` is a variable of ${call}, which still runs. It is set when ${call} ends: \`yield* wait("${call}")\`.`
    }
    if (d.code === UNKNOWN_MODULE && packageOf(at.slice(1, -1)) !== undefined) {
      return `${message} A session offers ${this.#files.packages.map((one) => one.name).join(", ")} and node's own modules (\`node:fs\`).`
    }
    if (d.code === UNASSIGNABLE_ARGUMENT && text.slice(0, start).endsWith(`${YIELD}(`)) {
      return `This Effect needs a service the session does not have: provide it with \`Effect.provide\` first.\n${message}`
    }
    return message
  }

  #namesOf(file: string, snippet: Read): Pick<Checked, "values" | "types"> {
    const checker = this.#last!.getTypeChecker()
    const module = checker.getSymbolAtLocation(this.#last!.getSourceFile(file)!)
    const exported = module === undefined ? [] : checker.getExportsOfModule(module)
    const isValue = (symbol: ts.Symbol): boolean =>
      ((symbol.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(symbol) : symbol).flags & ts.SymbolFlags.Value) !== 0
    const values = exported.filter(isValue).map((symbol) => symbol.name)
    return { values, types: [...snippet.declared.keys()].filter((name) => !values.includes(name)) }
  }
}
