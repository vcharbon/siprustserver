/**
 * The types of a session. Each call is a module of its own that imports the
 * names it mentions from the calls that set them, so a name keeps its type and
 * can be declared again with another.
 */
import * as path from "node:path"
import ts from "typescript"
import type { RejectedError } from "./answer.ts"
import { OPTIONS, SessionFiles } from "./session-files.ts"
import type { OfferedPackage, SessionModule } from "./session-module.ts"
import { checkText, positionOf, type Read, RETURN, YIELD } from "./snippet.ts"
import { type Snapshot, Snapshots } from "./snapshots.ts"
import type { SurfaceText } from "./surface-text.ts"
import { packageOf } from "./workspace-imports.ts"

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
  readonly files: ReadonlyMap<string, Snapshot>
}

/** The offered module's name for the type every Effect has. */
const ANY_EFFECT = "__AnyEffect"

/** The line that brings `carried` into a call's module. */
const importLine = ({ assignable, cell, name }: Carried): string =>
  assignable ? `declare let ${name}: typeof import("./__r${cell}").${name}` : `import { ${name} } from "./__r${cell}"`

/** What a call's module imports: the functions of `modules` and their types, a type that two state (one the file of the other) from the first. */
const offeredText = (modules: ReadonlyArray<{ readonly module: SessionModule; readonly text: SurfaceText }>): string =>
  [
    ...PRELUDE.map((name) => `export * as ${name} from "effect/${name}"`),
    `import type { Effect as __Effect } from "effect/Effect"`,
    `import type { Scope as __Scope } from "effect/Scope"`,
    `type __Yielded<T> = 0 extends 1 & T ? any : T extends __Effect<infer A, unknown, unknown> ? A : never`,
    `export declare const ${YIELD}: <T extends __Effect<unknown, unknown, __Scope>>(effect: T) => __Yielded<T>`,
    `export type ${ANY_EFFECT} = __Effect<unknown, unknown, unknown>`,
    `export declare const ${RETURN}: (value?: unknown) => unknown`,
    ...modules.flatMap(({ module, text }, index) => {
      const stated = new Set(modules.slice(0, index).flatMap((before) => [...before.text.types.keys()]))
      return [
        `import type { ${module.surface.interface} as __Functions${index} } from ${JSON.stringify(module.surface.file)}`,
        ...text.members.map(({ name }) => `export declare const ${name}: __Functions${index}[${JSON.stringify(name)}]`),
        `export type { ${[...text.types.keys()].filter((name) => !stated.has(name)).join(", ")} } from ${JSON.stringify(module.surface.file)}`
      ]
    })
  ].join("\n")

/** The checker's codes for a name nothing declares. */
const UNKNOWN_NAME = new Set([2304, 2552, 18004, 2503])
const UNKNOWN_MODULE = 2307
const UNASSIGNABLE_ARGUMENT = 2345
/** The checker's codes for a type exported as a value is, which the text a call runs never is. */
const TYPE_EXPORTED = new Set([1205, 1448])

const unwrapped = (one: ts.Expression): ts.Expression => (ts.isParenthesizedExpression(one) ? unwrapped(one.expression) : one)

/** The expression at `start`, its parentheses left out, that is the argument of a {@link YIELD}. */
const yieldedAt = (node: ts.Node, start: number): ts.Expression | undefined =>
  ts.forEachChild(node, (child) => {
    if (child.pos > start || start >= child.end) return undefined
    const yielded = ts.isCallExpression(child) && child.expression.getText() === YIELD ? child.arguments[0] : undefined
    const argument = yielded === undefined ? undefined : unwrapped(yielded)
    return argument?.getStart() === start ? argument : yieldedAt(child, start)
  })

/** Whether `d` is of an import that brings types alone from a package not found: the file runs without it, its types unknown. */
const isTypeOfUnknownPackage = (d: ts.Diagnostic): boolean => {
  const { start = 0, file } = d
  const statement = file?.statements.find((one) => one.pos <= start && start < one.end)
  return d.code === UNKNOWN_MODULE && statement !== undefined && ts.isImportDeclaration(statement) && statement.importClause?.isTypeOnly === true &&
    ts.isStringLiteral(statement.moduleSpecifier) && packageOf(statement.moduleSpecifier.text) !== undefined
}

/** The errors a rejected call answers at most. */
const ERRORS_SHOWN = 20

const messageIn = (d: ts.Diagnostic): string => Snapshots.shown(ts.flattenDiagnosticMessageText(d.messageText, "\n"))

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

  snapshotAt(file: string, version: string): Snapshot | undefined {
    return this.#files.snapshots.at(file, version)
  }

  /** The file of the workspace that `specifier` names in the file `containing`, as it stands now. */
  standing(specifier: string, containing: string): Snapshot | undefined {
    return this.#files.standing(specifier, containing)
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
    const own = this.#diagnosticsOf(file).filter((d) => !TYPE_EXPORTED.has(d.code)).map((d) => ({
      ...positionOf(snippet.code, module.originOf(d.start ?? 0)),
      message: this.#messageOf(d, module.text, running)
    }))
    const read = snippet.imports.flatMap(({ at, specifier }) => {
      const snapshot = this.#files.importedBy(file, specifier)
      return snapshot === undefined ? [] : [{ specifier, snapshot, at }]
    })
    const imported = read.flatMap(({ at, snapshot }) => this.#errorsReached(snapshot).map((message) => ({ ...positionOf(snippet.code, at), message })))
    const errors = [...this.#requireRefused(snippet, carried), ...own, ...imported]
    if (errors.length > 0) {
      this.#files.drop(number)
      return { errors: errors.slice(0, ERRORS_SHOWN) }
    }
    return { ...this.#namesOf(file, snippet), files: new Map(read.map(({ snapshot, specifier }) => [specifier, snapshot])) }
  }

  /** The errors of `snapshot`, a workspace file read by itself, and of those it reaches, each at its place. */
  errorsIn(snapshot: Snapshot): ReadonlyArray<string> {
    this.#diagnosticsOf(this.#files.snapshots.nameOf(snapshot))
    return this.#errorsReached(snapshot).slice(0, ERRORS_SHOWN)
  }

  /** The refusal of node's `require`, which no session has; a variable of that name is the agent's. */
  #requireRefused(snippet: Read, carried: ReadonlyArray<Carried>): ReadonlyArray<RejectedError> {
    if (snippet.requires === undefined || snippet.declared.has("require") || carried.some(({ name }) => name === "require")) return []
    return [{
      ...positionOf(snippet.code, snippet.requires),
      message: "require(...) is not offered here: write `import { name } from \"node:fs\"` at the top level"
    }]
  }

  #diagnosticsOf(file: string): ReadonlyArray<ts.Diagnostic> {
    this.#last = ts.createProgram([file], OPTIONS, this.#files.host, this.#last)
    return this.#errorsOf(file)
  }

  /** The errors of `file`; none for one the check does not read, as JavaScript that only a declared file imports. */
  #errorsOf(file: string): ReadonlyArray<ts.Diagnostic> {
    const source = this.#last!.getSourceFile(file)
    if (source === undefined) return []
    return [...this.#last!.getSyntacticDiagnostics(source), ...this.#last!.getSemanticDiagnostics(source)]
      .filter((d) => d.category === ts.DiagnosticCategory.Error)
  }

  /** The errors of `snapshot` and of those it reaches, each at its place in its file; none for a type of a package not found. */
  #errorsReached(snapshot: Snapshot): ReadonlyArray<string> {
    return Snapshots.reachedFrom(snapshot).flatMap((one) =>
      this.#errorsOf(this.#files.snapshots.nameOf(one)).filter((d) => !isTypeOfUnknownPackage(d)).map((d) => {
        const { character, line } = d.file!.getLineAndCharacterOfPosition(d.start ?? 0)
        const shown = path.relative(this.#files.workspace, one.file)
        return `${shown}:${line + 1}:${character + 1}: ${messageIn(d)}${this.#offerOf(d)}`
      })
    )
  }

  /** What a session offers, after the message of an import of a package that is not found; nothing after another. */
  #offerOf(d: ts.Diagnostic): string {
    const specifier = d.file?.text.slice(d.start ?? 0, (d.start ?? 0) + (d.length ?? 0)).slice(1, -1)
    return d.code === UNKNOWN_MODULE && specifier !== undefined && packageOf(specifier) !== undefined
      ? ` A session offers ${this.#files.packages.map((one) => one.name).join(", ")} and node's own modules (\`node:fs\`).`
      : ""
  }

  #messageOf(d: ts.Diagnostic, text: string, running: (name: string) => string | undefined): string {
    const message = messageIn(d)
    const start = d.start ?? 0
    const at = text.slice(start, start + (d.length ?? 0))
    if (UNKNOWN_NAME.has(d.code)) {
      const call = running(at)
      if (call !== undefined) return `\`${at}\` is a variable of ${call}, which still runs. It is set when ${call} ends: \`yield* wait("${call}")\`.`
    }
    const offer = this.#offerOf(d)
    if (offer !== "") return `${message}${offer}`
    const yielded = d.code === UNASSIGNABLE_ARGUMENT ? yieldedAt(d.file!, start) : undefined
    if (yielded === undefined) return message
    const checker = this.#last!.getTypeChecker()
    const type = checker.getTypeAtLocation(yielded)
    return checker.isTypeAssignableTo(type, this.#anyEffect(checker))
      ? `This Effect needs a service the session does not have: provide it with \`Effect.provide\` first.\n${message}`
      : `\`yield*\` takes an Effect, and this is a value of type ${Snapshots.shown(checker.typeToString(type))}: write it without \`yield*\`.`
  }

  #anyEffect(checker: ts.TypeChecker): ts.Type {
    const offered = checker.getSymbolAtLocation(this.#last!.getSourceFile(this.#files.cell(0))!)!
    return checker.getDeclaredTypeOfSymbol(checker.getExportsOfModule(offered).find(({ name }) => name === ANY_EFFECT)!)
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
