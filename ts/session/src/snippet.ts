/**
 * One snippet of an agent read as the body of an Effect generator: what it
 * declares and names, and the two texts made of it. The CHECK text is a module
 * whose top level is the snippet's own, each `yield*` a call of
 * {@link YIELD}, so its variables, functions, classes, types and imports are
 * exported as they stand. The RUN text is the generator itself, its imports
 * moved before it.
 */
import ts from "typescript"
import { type Edit, edited } from "./text-edits.ts"

/** A place in an agent's own text, both from 1. */
export interface Position {
  readonly line: number
  readonly column: number
}

/** Why a snippet is refused before the checker reads it, at an offset of its text. */
export interface Refusal {
  readonly at: number
  readonly message: string
}

export interface Import {
  readonly specifier: string
  readonly at: number
  /** The names it brings; none for an import made for what loading the module does. */
  readonly names: ReadonlyArray<string>
}

export interface Snippet {
  readonly code: string
  /** The names the top level declares or imports, each `true` where a later call may assign it. */
  readonly declared: ReadonlyMap<string, boolean>
  /** Every identifier the snippet writes. */
  readonly mentioned: ReadonlySet<string>
  /** Where the snippet first calls `require`. */
  readonly requires: number | undefined
  /** Each top-level import, in the order written. */
  readonly imports: ReadonlyArray<Import>
}

/** The checked module's name for the function that gives what a `yield*` of an Effect gives. */
export const YIELD = "__yield"
/** The checked module's name for what a `return` before the end throws. */
export const RETURN = "__return"
/** The name the call's value takes in the checked module. */
export const VALUE = "__value"
/** The run text's one export: given a register, the generator. */
export const RUN = "__run"

const OPEN = "function* __snippet() {\n"

const offsetOf = (position: number): number => position - OPEN.length

/** The place of `offset` in `code`. */
export const positionOf = (code: string, offset: number): Position => {
  const before = code.slice(0, Math.max(0, offset)).split("\n")
  return { line: before.length, column: before.at(-1)!.length + 1 }
}

const parse = (code: string) => {
  const file = ts.createSourceFile("snippet.ts", `${OPEN}${code}\n}`, ts.ScriptTarget.ESNext, true, ts.ScriptKind.TS)
  const wrapper = file.statements[0] as ts.FunctionDeclaration
  const syntax = (file as unknown as { readonly parseDiagnostics: ReadonlyArray<ts.DiagnosticWithLocation> }).parseDiagnostics
  const closed = file.statements.length === 1 && wrapper.body !== undefined
  const statements: ReadonlyArray<ts.Statement> = wrapper.body?.statements ?? []
  return { statements, syntax, closed }
}

const namesOf = (name: ts.BindingName): ReadonlyArray<ts.Identifier> =>
  ts.isIdentifier(name)
    ? [name]
    : name.elements.flatMap((element) => ts.isOmittedExpression(element) ? [] : namesOf(element.name))

const importedNames = (statement: ts.ImportDeclaration): ReadonlyArray<ts.Identifier> => {
  const clause = statement.importClause
  if (clause === undefined) return []
  const bindings = clause.namedBindings
  return [
    ...(clause.name === undefined ? [] : [clause.name]),
    ...(bindings === undefined
      ? []
      : ts.isNamespaceImport(bindings)
      ? [bindings.name]
      : bindings.elements.map((element) => element.name))
  ]
}

/** The names one top-level statement declares, each with whether a later call may assign it. */
const declaredBy = (statement: ts.Statement): ReadonlyArray<readonly [ts.Identifier, boolean]> => {
  if (ts.isVariableStatement(statement)) {
    const assignable = (statement.declarationList.flags & (ts.NodeFlags.Const | ts.NodeFlags.Using)) === 0
    return statement.declarationList.declarations.flatMap((one) => namesOf(one.name)).map((name) => [name, assignable] as const)
  }
  if (ts.isImportDeclaration(statement)) return importedNames(statement).map((name) => [name, false] as const)
  if (
    ts.isFunctionDeclaration(statement) || ts.isClassDeclaration(statement) || ts.isInterfaceDeclaration(statement) ||
    ts.isTypeAliasDeclaration(statement) || ts.isEnumDeclaration(statement)
  ) return statement.name === undefined ? [] : [[statement.name, false]]
  return []
}

const ownScope = (node: ts.Node): boolean => ts.isFunctionLike(node) || ts.isPropertyDeclaration(node) || ts.isClassStaticBlockDeclaration(node)

/** A `yield*` in a function that is no generator, which reads as a variable `yield` multiplied. */
const isStrayYield = (node: ts.Node): boolean =>
  ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.AsteriskToken && ts.isIdentifier(node.left) && node.left.text === "yield"

const refusalOf = (node: ts.Node, nested: boolean): string | undefined => {
  if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
    return "import(...) is not offered here: write `import { name } from \"./file.ts\"` at the top level"
  }
  if (isStrayYield(node)) {
    return "`yield*` runs nothing inside a function that is no generator. For a list, write `yield* Effect.forEach(list, (item) => ...)`. For a function, wrap its body: `Effect.gen(function*() { ... })`"
  }
  if (nested) return undefined
  if (ts.isAwaitExpression(node) || (ts.isForOfStatement(node) && node.awaitModifier !== undefined)) {
    return "the code is the body of an Effect generator and has no await: write `yield* Effect.promise(() => ...)`"
  }
  if (ts.isYieldExpression(node) && node.asteriskToken === undefined) return "write `yield*`, with its star, to run an Effect"
  return undefined
}

const refusedStatement = (statement: ts.Statement): string | undefined =>
  ts.isExportDeclaration(statement) || ts.isExportAssignment(statement)
    ? "a call exports nothing: its top-level names stay for the next calls as they are"
    : undefined

/** Everything {@link read} takes from the snippet's tree in one walk. */
interface Walked {
  readonly refusals: Array<Refusal>
  readonly mentioned: Set<string>
  readonly yields: Array<ts.YieldExpression>
  readonly returns: Array<ts.ReturnStatement>
  readonly requires: Array<number>
}

const walk = (node: ts.Node, nested: boolean, into: Walked): void => {
  const refused = refusalOf(node, nested)
  if (refused !== undefined) into.refusals.push({ at: offsetOf(node.getStart()), message: refused })
  if (ts.isIdentifier(node)) into.mentioned.add(node.text)
  if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "require") into.requires.push(offsetOf(node.getStart()))
  if (!nested && ts.isYieldExpression(node)) into.yields.push(node)
  if (!nested && ts.isReturnStatement(node)) into.returns.push(node)
  const inner = nested || ownScope(node)
  ts.forEachChild(node, (child) => walk(child, inner, into))
}

/** Removes the `export` a declaration was pasted with. */
const withoutExport = (statement: ts.Statement): ReadonlyArray<Edit> =>
  (ts.canHaveModifiers(statement) ? ts.getModifiers(statement) ?? [] : [])
    .filter((modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword || modifier.kind === ts.SyntaxKind.DefaultKeyword)
    .map((modifier) => ({ at: offsetOf(modifier.getStart()), remove: modifier.getEnd() - modifier.getStart(), insert: "" }))

/** The expression of `node` between `open` and `)`, `lead` characters before it replaced. */
const enclosed = (at: number, remove: number, open: string, end: number): ReadonlyArray<Edit> => [
  { at, remove, insert: open },
  { at: end, remove: 0, insert: ")" }
]

/** The value the snippet ends on: the statement that states it, and its expression. */
const valueOf = (statements: ReadonlyArray<ts.Statement>) => {
  const last = statements.at(-1)
  return last !== undefined && (ts.isExpressionStatement(last) || ts.isReturnStatement(last)) && last.expression !== undefined
    ? { statement: last, start: offsetOf(last.getStart()), from: offsetOf(last.expression.getStart()), end: offsetOf(last.expression.getEnd()) }
    : undefined
}

/** A snippet read: its names, and the edits its two texts are made with. */
export interface Read extends Snippet {
  readonly checkEdits: ReadonlyArray<Edit>
  readonly runEdits: ReadonlyArray<Edit>
  /** The snippet's import statements, as written. */
  readonly importText: string
}

/** `code` read, or every reason it is no body of a generator, one that it declares a name of `functions`, those the session offers. */
export const read = (code: string, functions: ReadonlySet<string>): Read | { readonly refusals: ReadonlyArray<Refusal> } => {
  const { closed, statements, syntax } = parse(code)
  if (syntax.length > 0) {
    return { refusals: syntax.map((d) => ({ at: Math.min(offsetOf(d.start), code.length), message: ts.flattenDiagnosticMessageText(d.messageText, " ") })) }
  }
  if (!closed) return { refusals: [{ at: 0, message: "a `}` closes more than the code opened" }] }
  const walked: Walked = { refusals: [], mentioned: new Set(), yields: [], returns: [], requires: [] }
  for (const statement of statements) {
    const refused = refusedStatement(statement)
    if (refused !== undefined) walked.refusals.push({ at: offsetOf(statement.getStart()), message: refused })
    walk(statement, false, walked)
  }
  const declared = statements.flatMap(declaredBy)
  for (const [name] of declared) {
    if (functions.has(name.text)) walked.refusals.push({ at: offsetOf(name.getStart()), message: `\`${name.text}\` is a function of the session: give this another name.` })
  }
  if (walked.refusals.length > 0) return { refusals: walked.refusals }
  const value = valueOf(statements)
  const imports = statements.filter(ts.isImportDeclaration)
  const bare = statements.flatMap(withoutExport)
  return {
    code,
    declared: new Map(declared.map(([name, assignable]) => [name.text, assignable])),
    mentioned: walked.mentioned,
    requires: walked.requires[0],
    imports: imports.map((one) => ({
      specifier: (one.moduleSpecifier as ts.StringLiteral).text,
      at: offsetOf(one.getStart()),
      names: importedNames(one).map(({ text }) => text)
    })),
    importText: imports.map((one) => one.getText()).join("\n"),
    checkEdits: [
      ...bare,
      ...(value === undefined ? [] : enclosed(value.start, value.from - value.start, `const ${VALUE} = (`, value.end)),
      ...walked.yields.flatMap((one) => {
        const [from, to] = [offsetOf(one.getStart()), offsetOf(one.expression!.getStart())]
        return enclosed(from, to - from, `${YIELD}(`, offsetOf(one.getEnd()))
      }),
      ...walked.returns.filter((one) => one !== value?.statement).flatMap((one) => {
        const from = offsetOf(one.getStart())
        return one.expression === undefined
          ? [{ at: from, remove: "return".length, insert: `throw ${RETURN}()` }]
          : enclosed(from, "return".length, `throw ${RETURN}(`, offsetOf(one.expression.getEnd()))
      })
    ],
    runEdits: [
      ...bare,
      ...imports.map((one) => ({ at: offsetOf(one.getStart()), remove: one.getEnd() - one.getStart(), insert: ";" })),
      ...(value === undefined ? [] : enclosed(value.start, value.from - value.start, "return (", value.end))
    ]
  }
}

/** The module the checker reads: `header` (one line per carried name), then the snippet. */
export const checkText = (snippet: Read, header: string) =>
  edited(snippet.code, [
    { at: 0, remove: 0, insert: `${header}\n` },
    ...snippet.checkEdits,
    { at: snippet.code.length, remove: 0, insert: `\nexport { ${[...snippet.declared.keys()].join(", ")} }` }
  ])

const accessor = (name: string, assignable: boolean): string =>
  `get ${name}() { return ${name} }${assignable ? `, set ${name}(__to) { ${name} = __to }` : ""}`

/**
 * The module a call runs: `header`, the snippet's imports, then the
 * generator, which first gives its register one live accessor per name of
 * `values`; an accessor throws while its variable is not set.
 */
export const runText = (snippet: Read, header: string, values: ReadonlyArray<string>) =>
  edited(snippet.code, [
    {
      at: 0,
      remove: 0,
      insert: `${header}\n${snippet.importText}\nexport const ${RUN} = (__register) => function*() { __register({ ${
        values.map((name) => accessor(name, snippet.declared.get(name) === true)).join(", ")
      } });\n`
    },
    ...snippet.runEdits,
    { at: snippet.code.length, remove: 0, insert: "\n}" }
  ])
