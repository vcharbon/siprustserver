/**
 * An SDK's `.d.ts` text, generated from the tooling's own sources
 * ({@link Sources}): the header, each exported type alias of the types file
 * expanded to plain literal and object types, a value of another alias by its
 * name and each property under the doc comment of its declaration, each
 * surface file as written (its imports of the sources dropped), then one declared value per member of
 * the values interface. The text declares everything it names, so it
 * typechecks a workspace's files with no source of the tooling and no other
 * declaration on the path; {@link generate} refuses a text that does not
 * typecheck on its own.
 */
import * as Effect from "effect/Effect"
import * as Schema from "effect/Schema"
import * as path from "node:path"
import ts from "typescript"
import { declarationPathOf } from "./sdk-module.js"
import { hostWith, WORKSPACE_OPTIONS } from "./typecheck.js"

export class DeclarationsUngenerated extends Schema.TaggedError<DeclarationsUngenerated>()("CaseModules.DeclarationsUngenerated", {
  reason: Schema.String
}) {
  override get message(): string {
    return `the SDK's .d.ts: ${this.reason}`
  }
}

/** What an SDK's `.d.ts` is generated from. */
export interface Sources {
  /** The specifier the text declares, as a workspace file imports it. */
  readonly specifier: string
  /** The text's opening comment, as written. */
  readonly header: string
  /** The file (absolute) whose exported type aliases are expanded. */
  readonly types: string
  /** The files (absolute) kept as written, in order; each may import the sources alone. */
  readonly surfaces: ReadonlyArray<string>
  /** The interface, declared in a surface file, each member of which becomes a declared value. */
  readonly values: string
  /** The compiler options the sources are read under. */
  readonly options: ts.CompilerOptions
}

const NODE_FLAGS = ts.NodeBuilderFlags.NoTruncation | ts.NodeBuilderFlags.InTypeAlias |
  ts.NodeBuilderFlags.MultilineObjectLiterals | ts.NodeBuilderFlags.UseSingleQuotesForStringLiteralType

const leadingComment = (text: string, node: ts.Node): string =>
  (ts.getLeadingCommentRanges(text, node.getFullStart()) ?? []).map((range) => text.slice(range.pos, range.end)).join("\n")

const isExported = (node: ts.Node): boolean =>
  ts.canHaveModifiers(node) && (ts.getModifiers(node) ?? []).some((m) => m.kind === ts.SyntaxKind.ExportKeyword)

/** The specifier a source file at `file` is imported by from a sibling. */
const ownSpecifier = (file: string): string => `./${path.basename(file).replace(/\.ts$/, ".js")}`

/** The types a value of `type` is one of or holds as an element, each with its own properties. */
const heldBy = (checker: ts.TypeChecker, type: ts.Type): ReadonlyArray<ts.Type> => {
  if (type.isUnion()) return type.types.flatMap((one) => heldBy(checker, one))
  return checker.isArrayType(type) || checker.isTupleType(type)
    ? checker.getTypeArguments(type as ts.TypeReference).flatMap((one) => heldBy(checker, one))
    : [type]
}

/** No text of a source file: a printed node takes its comments from none, as its own stands in another file. */
const NOWHERE: ts.TextRange = { pos: -1, end: -1 }

/** `doc` as the text between the delimiters of a comment. */
const commentOf = (doc: string): string => {
  const lines = doc.replaceAll("*/", "* /").split("\n")
  return lines.length === 1 ? `* ${doc} ` : `*\n${lines.map((line) => ` * ${line}`.trimEnd()).join("\n")}\n `
}

/** The name a key of a type literal states. */
const keyOf = (name: ts.PropertyName | undefined): string | undefined =>
  name !== undefined && (ts.isStringLiteral(name) || ts.isIdentifier(name)) ? name.text : undefined

/** How the expansion of one alias is written. */
interface Writing {
  readonly checker: ts.TypeChecker
  /** The other aliases of the file, each by its type: a value inside the expansion of one of them is written by its name. */
  readonly named: ReadonlyMap<ts.Type, string>
}

/** `node`, a value of `type` inside an expansion: the alias of its type, of its elements' type, else the expansion written by {@link documented}. */
const written = (writing: Writing, node: ts.TypeNode, type: ts.Type | undefined): ts.TypeNode => {
  if (type === undefined) return documented(writing, node, [])
  const { checker, named } = writing
  const name = named.get(type)
  if (name !== undefined) return ts.factory.createTypeReferenceNode(name)
  if (ts.isParenthesizedTypeNode(node)) {
    const inner = written(writing, node.type, type)
    return ts.isTypeReferenceNode(inner) ? inner : ts.factory.updateParenthesizedType(node, inner)
  }
  if (ts.isTypeOperatorNode(node)) return ts.factory.updateTypeOperatorNode(node, written(writing, node.type, type))
  if (ts.isArrayTypeNode(node) && checker.isArrayType(type)) {
    return ts.factory.updateArrayTypeNode(node, written(writing, node.elementType, checker.getTypeArguments(type as ts.TypeReference)[0]))
  }
  const stated = checker.getNonNullableType(type)
  const last = ts.isUnionTypeNode(node) ? node.types.at(-1) : undefined
  if (ts.isUnionTypeNode(node) && stated !== type && last?.kind === ts.SyntaxKind.UndefinedKeyword) {
    const rest = node.types.slice(0, -1)
    const whole = named.get(stated)
    if (whole !== undefined) return ts.factory.createUnionTypeNode([ts.factory.createTypeReferenceNode(whole), last])
    if (rest.length === 1) return ts.factory.createUnionTypeNode([written(writing, rest[0]!, stated), last])
  }
  return documented(writing, node, [type])
}

/**
 * `node`, the expansion of a value of one of `types`, each property under the
 * doc comment of its symbol. A literal among several is the first of `types`,
 * in order, with its very properties.
 */
const documented = <N extends ts.Node>(writing: Writing, node: N, types: ReadonlyArray<ts.Type>): N => {
  const { checker } = writing
  const left = types.flatMap((type) => heldBy(checker, type))
  const literal = (at: ts.TypeLiteralNode): ts.TypeLiteralNode => {
    const names = at.members.flatMap(({ name }) => keyOf(name) ?? [])
    const found = left.findIndex((type) => {
      const properties = type.getProperties()
      return properties.length === names.length && properties.every(({ name }) => names.includes(name))
    })
    const [type] = found < 0 ? [] : left.splice(found, 1)
    return ts.factory.updateTypeLiteralNode(at, ts.factory.createNodeArray(at.members.map((member) => {
      if (ts.isIndexSignatureDeclaration(member)) {
        return ts.factory.updateIndexSignature(member, member.modifiers, member.parameters, written(writing, member.type, type?.getStringIndexType()))
      }
      if (!ts.isPropertySignature(member) || member.type === undefined) return member
      const key = keyOf(member.name)
      const property = key === undefined ? undefined : type?.getProperty(key)
      const value = property === undefined ? undefined : checker.getTypeOfSymbol(property)
      const typed = ts.factory.updatePropertySignature(member, member.modifiers, member.name, member.questionToken, written(writing, member.type, value))
      const doc = property === undefined ? "" : ts.displayPartsToString(property.getDocumentationComment(checker))
      return doc === "" ? typed : ts.addSyntheticLeadingComment(typed, ts.SyntaxKind.MultiLineCommentTrivia, commentOf(doc), true)
    })))
  }
  const visit = (at: ts.Node): ts.Node => ts.isTypeLiteralNode(at) ? literal(at) : ts.visitEachChild(at, visit, undefined)
  return visit(node) as N
}

/** `node` and all it holds printed without the comments of the sources they come from. */
const uncommented = (node: ts.Node): void => {
  ts.setCommentRange(node, NOWHERE)
  ts.forEachChild(node, uncommented)
}

/** Every exported alias of `file`, expanded. */
const expandedTypes = (program: ts.Program, file: ts.SourceFile): ReadonlyArray<string> => {
  const checker = program.getTypeChecker()
  const printer = ts.createPrinter()
  const out: Array<string> = []
  const aliases = file.statements.filter((statement) => ts.isTypeAliasDeclaration(statement)).filter(isExported)
  const named = new Map<ts.Type, string>()
  for (const { name } of aliases) {
    const type = checker.getTypeAtLocation(name)
    if ((type.isUnion() || (type.flags & ts.TypeFlags.Object) !== 0) && !named.has(type)) named.set(type, name.text)
  }
  for (const statement of aliases) {
    const type = checker.getTypeAtLocation(statement.name)
    const node = checker.typeToTypeNode(type, undefined, NODE_FLAGS)
    if (node === undefined) throw new Error(`${statement.name.text} has no expansion`)
    uncommented(node)
    const printed = printer.printNode(ts.EmitHint.Unspecified, documented({ checker, named }, node, [type]), file)
    const comment = leadingComment(file.text, statement)
    out.push(`${comment === "" ? "" : `${comment}\n`}export type ${statement.name.text} = ${printed}\n`)
  }
  return out
}

/** A surface file without its imports of `own`; any other import is refused. */
const surfaceText = (file: ts.SourceFile, own: ReadonlySet<string>): string => {
  const kept: Array<string> = []
  for (const statement of file.statements) {
    if (ts.isImportDeclaration(statement)) {
      const from = (statement.moduleSpecifier as ts.StringLiteral).text
      if (!own.has(from)) throw new Error(`${path.basename(file.fileName)} imports ${from}: it may import the SDK's own sources alone`)
      continue
    }
    kept.push(file.text.slice(statement.getFullStart(), statement.getEnd()).replace(/^\n+/, ""))
  }
  return kept.join("\n\n")
}

/** One declared value per member of the interface `name` the files `surfaces` declare. */
const values = (program: ts.Program, surfaces: ReadonlyArray<ts.SourceFile>, name: string): ReadonlyArray<string> => {
  const declared = surfaces.flatMap((file) => file.statements)
    .find((s): s is ts.InterfaceDeclaration => ts.isInterfaceDeclaration(s) && s.name.text === name)
  if (declared === undefined) throw new Error(`no surface file declares an interface ${name}`)
  const checker = program.getTypeChecker()
  return checker.getPropertiesOfType(checker.getTypeAtLocation(declared.name)).map((member) =>
    `export declare const ${member.name}: ${name}["${member.name}"]`
  )
}

/** The diagnostics of `text` checked alone, as the `.d.ts` of `specifier`. */
export const diagnosticsOf = (specifier: string, text: string): ReadonlyArray<string> => {
  const program = ts.createProgram([declarationPathOf(specifier)], WORKSPACE_OPTIONS, hostWith(WORKSPACE_OPTIONS, { specifier, text }))
  return ts.getPreEmitDiagnostics(program).map((d) => ts.flattenDiagnosticMessageText(d.messageText, "\n"))
}

/** The text of the `.d.ts` `sources` state, or why it is refused. */
export const generate = (sources: Sources) =>
  Effect.try({
    try: () => {
      const program = ts.createProgram([sources.types, ...sources.surfaces], sources.options)
      const types = program.getSourceFile(sources.types)
      const surfaces = sources.surfaces.map((file) => program.getSourceFile(file))
      if (types === undefined || surfaces.some((file) => file === undefined)) throw new Error("the SDK sources are not found")
      const errors = ts.getPreEmitDiagnostics(program).map((d) => ts.flattenDiagnosticMessageText(d.messageText, "\n"))
      if (errors.length > 0) throw new Error(`the SDK sources do not typecheck: ${errors.join("; ")}`)
      const read = surfaces as ReadonlyArray<ts.SourceFile>
      const own = new Set([sources.types, ...sources.surfaces].map(ownSpecifier))
      return [
        sources.header,
        ...expandedTypes(program, types),
        ...read.flatMap((file) => [surfaceText(file, own), ""]),
        ...values(program, read, sources.values),
        ""
      ].join("\n")
    },
    catch: (e) => new DeclarationsUngenerated({ reason: e instanceof Error ? e.message : String(e) })
  }).pipe(
    Effect.flatMap((text) => {
      const errors = diagnosticsOf(sources.specifier, text)
      return errors.length === 0
        ? Effect.succeed(text)
        : Effect.fail(new DeclarationsUngenerated({ reason: `it does not typecheck on its own: ${errors.slice(0, 5).join("; ")}` }))
    })
  )
