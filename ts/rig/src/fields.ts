/**
 * The keys a file of the rig states, read from its JSON Schema: a manifest's
 * and a lane file's from their Effect schemas ({@link ofSchema}), a part's as
 * the rig path holds it ({@link ofDocument}). A schema's own `description` is
 * the one text of a key: a refusal ({@link describing}) and a session's `help`
 * ({@link textOf}) both state it.
 */
import * as Schema from "effect/Schema"

/** A key of a file. */
export interface Field {
  /** The keys from the file's root: `[]` is an element of a list, `<name>` a key the file chooses. */
  readonly path: ReadonlyArray<string>
  readonly type: string
  /** Whether the file must state it: one with a default may be left out. */
  readonly required: boolean
  readonly default?: unknown
  readonly description?: string
}

type Node = Readonly<Record<string, unknown>>

const ELEMENT = "[]"
const CHOSEN = "<name>"

const isNode = (value: unknown): value is Node => typeof value === "object" && value !== null && !Array.isArray(value)

const nodesOf = (value: unknown): ReadonlyArray<Node> => (Array.isArray(value) ? value.filter(isNode) : [])

const entriesOf = (value: unknown): ReadonlyArray<readonly [string, Node]> =>
  isNode(value) ? Object.entries(value).filter((entry): entry is [string, Node] => isNode(entry[1])) : []

/** `node` with what its `allOf` and its `$ref` state, its own keywords first; a `$ref` met again on the way down, `open`, is not followed. */
const whole = (node: Node, defs: Node, open: ReadonlySet<string>): readonly [Node, ReadonlySet<string>] => {
  const parts = nodesOf(node["allOf"]).map((part) => whole(part, defs, open)[0])
  const name = typeof node["$ref"] === "string" ? node["$ref"].split("/").at(-1)! : undefined
  const named = name === undefined || open.has(name) ? undefined : defs[name]
  const [target, opened] = isNode(named) ? whole(named, defs, new Set([...open, name!])) : [{}, open]
  return [Object.assign({}, target, ...parts, node), opened]
}

/** What a number that may also be infinite or not a number reads as in Effect's JSON Schema, its second branch. */
const NOT_FINITE = "Infinity"

const branchesOf = (node: Node): ReadonlyArray<Node> =>
  [...nodesOf(node["anyOf"]), ...nodesOf(node["oneOf"])].filter(({ enum: values }) => !(Array.isArray(values) && values.includes(NOT_FINITE)))

const typeOf = (node: Node, defs: Node, open: ReadonlySet<string>): string => {
  const [read, opened] = whole(node, defs, open)
  const values = "const" in read ? [read["const"]] : read["enum"]
  if (Array.isArray(values)) return values.map((value) => JSON.stringify(value)).join(" | ")
  const branches = branchesOf(read)
  if (branches.length > 0) return [...new Set(branches.map((branch) => typeOf(branch, defs, opened)))].join(" | ")
  if (read["type"] === "object") return "table"
  if (read["type"] !== "array") return Array.isArray(read["type"]) ? read["type"].join(" | ") : String(read["type"] ?? "any value")
  const element = isNode(read["items"]) ? typeOf(read["items"], defs, opened) : undefined
  return element === undefined ? "list" : `list of ${element}`
}

const walk = (node: Node, defs: Node, at: ReadonlyArray<string>, open: ReadonlySet<string>): ReadonlyArray<Field> => {
  const [read, opened] = whole(node, defs, open)
  const required = Array.isArray(read["required"]) ? read["required"] : []
  const below = (child: Node, key: string) => walk(child, defs, [...at, key], opened)
  return [
    ...entriesOf(read["properties"]).flatMap(([key, child]) => {
      const [{ default: preset, description }] = whole(child, defs, opened)
      const field: Field = {
        path: [...at, key],
        type: typeOf(child, defs, opened),
        required: required.includes(key) && preset === undefined,
        ...(preset === undefined ? {} : { default: preset }),
        ...(typeof description === "string" ? { description } : {})
      }
      return [field, ...below(child, key)]
    }),
    ...entriesOf(read["patternProperties"]).flatMap(([, child]) => below(child, CHOSEN)),
    ...(isNode(read["additionalProperties"]) ? below(read["additionalProperties"], CHOSEN) : []),
    ...(isNode(read["items"]) ? below(read["items"], ELEMENT) : []),
    ...eitherOf(branchesOf(read).map((branch) => walk(branch, defs, at, opened)))
  ]
}

/** The keys of a value in one of several forms, each once: of the types it has in them, required where each form that is a table requires it. */
const eitherOf = (forms: ReadonlyArray<ReadonlyArray<Field>>): ReadonlyArray<Field> => {
  const tables = forms.filter((form) => form.length > 0).map((form) => new Map(form.map((field) => [keyOf(field.path), field])))
  const keys = new Set(tables.flatMap((table) => [...table.keys()]))
  return [...keys].map((key) => {
    const found = tables.flatMap((table) => table.get(key) ?? [])
    return {
      ...found[0]!,
      type: [...new Set(found.map(({ type }) => type))].join(" | "),
      required: found.length === tables.length && found.every(({ required }) => required)
    }
  })
}

/** `path` as a file's reader writes it: keys dotted, an element of a list as `[]`. */
export const keyOf = (path: ReadonlyArray<string>): string => path.join(".").replaceAll(`.${ELEMENT}`, ELEMENT)

/** The keys `schema` states, its `$ref`s read in `defs`, each once, in the schema's order. */
export const ofDocument = (schema: Node, defs: unknown = schema["$defs"]): ReadonlyArray<Field> => {
  const found = new Map<string, Field>()
  for (const field of walk(schema, isNode(defs) ? defs : {}, [], new Set())) {
    const key = keyOf(field.path)
    if (!found.has(key)) found.set(key, field)
  }
  return [...found.values()]
}

/** The keys of a file `schema` decodes. */
export const ofSchema = (schema: Schema.Constraint): ReadonlyArray<Field> => {
  const { definitions, schema: root } = Schema.toJsonSchemaDocument(schema)
  return ofDocument(root, definitions)
}

/** What the key at `path` of a file says of itself among `fields`, or the nearest key above it that says something; a list's index is `[]`. */
export const describing = (fields: ReadonlyArray<Field>, path: ReadonlyArray<string>): string | undefined => {
  for (let length = path.length; length > 0; length -= 1) {
    const found = fields.find((field) => field.path.length === length && field.path.every((key, i) => key === path[i] || (key === CHOSEN && path[i] !== ELEMENT)))
    if (found?.description !== undefined) return found.description
  }
  return undefined
}

const lineOf = (field: Field, key: string): string => {
  const stated = field.required ? ", required" : field.default === undefined ? "" : `, default ${JSON.stringify(field.default)}`
  return `${key}: ${field.type}${stated}${field.description === undefined ? "" : `\n  ${field.description}`}`
}

/** `fields` for a reader: each key with its type and its default, its description under it. A table with the keys of an earlier one names that one in their place. */
export const textOf = (fields: ReadonlyArray<Field>): string => {
  const tables = new Map<string, string>()
  const told: Array<string> = []
  let position = 0
  while (position < fields.length) {
    const field = fields[position]!
    const key = keyOf(field.path)
    const { length } = field.path
    const end = fields.findIndex(({ path }, i) => i > position && !(path.length > length && field.path.every((one, j) => one === path[j])))
    const below = fields.slice(position + 1, end < 0 ? fields.length : end)
    const keys = below.map((one) => lineOf(one, keyOf(one.path.slice(length)))).join("\n")
    const same = below.length === 0 ? undefined : tables.get(keys)
    told.push(lineOf(field, key), ...(same === undefined ? [] : [`  Its keys are those of ${same}.`]))
    if (below.length > 0 && same === undefined) tables.set(keys, key)
    position += same === undefined ? 1 : below.length + 1
  }
  return told.join("\n")
}

export * as Fields from "./fields.js"
