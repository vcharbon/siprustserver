/** A module's declarations read as text: each function with its doc comment and signature, and the types beside them. */
import * as fs from "node:fs"
import ts from "typescript"
import type { Surface } from "./session-module.ts"

export interface Member {
  /** The name it is called by, `group.name` for a member of a group. */
  readonly name: string
  readonly doc: string
  readonly signature: string
  /** The members of a group of functions. */
  readonly members: ReadonlyArray<Member>
}

export interface SurfaceText {
  readonly members: ReadonlyArray<Member>
  /** Each type the file exports beside the functions' interface: its text, empty where a file that the surface does not name states it. */
  readonly types: ReadonlyMap<string, string>
}

const docOf = (node: ts.Node): string =>
  ts.getJSDocCommentsAndTags(node).filter(ts.isJSDoc)
    .map((doc) => ts.getTextOfJSDocComment(doc.comment) ?? "").join("\n").replace(/\s*\n\s*/g, " ").trim()

const membersOf = (elements: ReadonlyArray<ts.TypeElement>, within: string): ReadonlyArray<Member> =>
  elements.flatMap((element) => {
    if (element.name === undefined) return []
    const name = `${within}${element.name.getText()}`
    const group = ts.isPropertySignature(element) && element.type !== undefined && ts.isTypeLiteralNode(element.type) ? element.type.members : []
    return [{ name, doc: docOf(element), signature: element.getText().replace(/^readonly /, ""), members: membersOf(group, `${name}.`) }]
  })

const exported = (statement: ts.Statement): boolean =>
  ts.canHaveModifiers(statement) && (ts.getModifiers(statement) ?? []).some((modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword)

const typesOf = (statement: ts.Statement): ReadonlyArray<readonly [string, string]> => {
  if ((ts.isInterfaceDeclaration(statement) || ts.isTypeAliasDeclaration(statement)) && exported(statement)) {
    return [[statement.name.text, statement.getText().replace(/^export /, "")]]
  }
  if (ts.isExportDeclaration(statement) && statement.exportClause !== undefined && ts.isNamedExports(statement.exportClause)) {
    return statement.exportClause.elements.map((element) => [element.name.text, ""])
  }
  return []
}

const parsed = (file: string): ts.SourceFile => ts.createSourceFile(file, fs.readFileSync(file, "utf8"), ts.ScriptTarget.ESNext, true)

/** The declarations of `surface`; throws where its file does not declare its interface. */
export const surfaceText = (surface: Surface): SurfaceText => {
  const file = parsed(surface.file)
  const functions = file.statements.find((one): one is ts.InterfaceDeclaration => ts.isInterfaceDeclaration(one) && one.name.text === surface.interface)
  if (functions === undefined) throw new Error(`${surface.file} declares no interface ${surface.interface}`)
  const beside = new Map(surface.types === undefined ? [] : parsed(surface.types).statements.flatMap(typesOf))
  const types = file.statements.flatMap(typesOf).filter(([name]) => name !== surface.interface)
  return {
    members: membersOf(functions.members, ""),
    types: new Map(types.map(([name, text]) => [name, text === "" ? beside.get(name) ?? "" : text]))
  }
}
