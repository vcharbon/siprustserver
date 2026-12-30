/** What `help` and `examples` print, made of the modules' declarations and of how a session behaves. */
import type { Example, SessionModule } from "./session-module.ts"
import type { Member, SurfaceText } from "./surface-text.ts"

/** A module with the functions it made and their declarations. */
export interface Served {
  readonly module: SessionModule
  readonly text: SurfaceText
  readonly functions: Readonly<Record<string, unknown>>
}

const LANGUAGE = `The code is the body of an Effect generator, checked by TypeScript before it runs.
- \`yield* effect\` at the top level runs an Effect. There is no \`await\`: write \`yield* Effect.promise(() => ...)\`.
- The value of the call is its last expression, or what it returns. Wrap an object: \`({ a, b })\`.
- Top-level variables, functions, classes, types and imports stay for the next calls, under their types. A name can be declared again with another type, except the name of a function below.
- A \`let\` may be assigned by a later call, and every function that reads it sees the new value. A function keeps the variables it was written with: declaring a name again does not change what earlier functions read.
- What a call acquires in its scope, and the fibers it forks as children, end with the call. A process it starts ends with the session, unless it is spawned detached.
- \`import { x } from "./file.ts"\` reads a file of the workspace, from its root. Import it again after a change to read the new version: a name imported before keeps its value and its type.
- Effect, Duration, Fiber, Option and Schedule are there without an import.
- A call that outlasts its wait goes on, and its answer states its id. Its variables appear when it ends. A call that fails keeps the variables it had set.
- An answer holds 20,000 characters. The whole value stays in its variable: print a part of it.`

const firstSentence = (doc: string): string => /^.*?[.:](?=\s|$)/.exec(doc)?.[0] ?? doc

const signatureLine = (member: Member): string => member.members.length > 0 ? member.name : member.signature.replace(/\s*\n\s*/g, " ")

const flat = (members: ReadonlyArray<Member>): ReadonlyArray<Member> =>
  members.flatMap((member) => (member.members.length > 0 ? flat(member.members) : [member]))

const moduleLines = ({ module, text }: Served): ReadonlyArray<string> => [
  `${module.name}: ${module.summary}`,
  ...flat(text.members).map((member) => `  ${member.name}: ${firstSentence(member.doc)}`)
]

const topicsOf = (served: ReadonlyArray<Served>): ReadonlyArray<string> => [
  ...new Set(served.flatMap(({ module }) => module.examples.map((example) => example.topic)))
]

const overview = (served: ReadonlyArray<Served>): string =>
  [
    LANGUAGE,
    "",
    ...served.flatMap((one) => [...moduleLines(one), ""]),
    `help(name) prints a function's declaration. examples(topic) prints code: ${topicsOf(served).join(", ")}.`
  ].join("\n")

/** The types `text` names, and those they name in turn, as the surface states them. */
const typesNamed = (text: string, types: ReadonlyMap<string, string>, seen: Set<string> = new Set()): ReadonlyArray<string> =>
  [...types].flatMap(([name, body]) => {
    if (seen.has(name) || body === "" || !new RegExp(`\\b${name}\\b`).test(text)) return []
    seen.add(name)
    return [body, ...typesNamed(body, types, seen)]
  })

const valueAt = (functions: Readonly<Record<string, unknown>>, name: string): unknown =>
  name.split(".").reduce<unknown>((at, part) => (typeof at === "object" && at !== null ? (at as Record<string, unknown>)[part] : undefined), functions)

const withGroups = (members: ReadonlyArray<Member>): ReadonlyArray<Member> => members.flatMap((member) => [member, ...withGroups(member.members)])

const declarationOf = (member: Member, text: SurfaceText): string =>
  [
    ...(member.doc === "" ? [] : [member.doc, ""]),
    ...(member.members.length > 0 ? flat(member.members).map((one) => `${one.name}: ${firstSentence(one.doc)}\n  ${signatureLine(one)}`) : [member.signature]),
    ...typesNamed(member.signature, text.types).flatMap((body) => ["", body])
  ].join("\n")

/** The text of `help(about)`: `about` a function, its name, or nothing. */
export const helpText = (served: ReadonlyArray<Served>, about: unknown): string => {
  if (about === undefined) return overview(served)
  for (const { functions, text } of served) {
    const member = withGroups(text.members).find((one) => one.name === about || (typeof about !== "string" && valueAt(functions, one.name) === about))
    if (member !== undefined) return declarationOf(member, text)
  }
  const names = served.flatMap(({ text }) => flat(text.members).map((member) => member.name))
  return `The session offers no such function. It has ${names.join(", ")}.`
}

const exampleText = (example: Example): string => `// ${example.title}\n${example.code.trim()}`

/** The text of `examples(topic)`. */
export const examplesText = (served: ReadonlyArray<Served>, topic: string | undefined): string => {
  const all = served.flatMap(({ module }) => module.examples)
  const found = all.filter((example) => example.topic === topic)
  if (found.length > 0) return found.map(exampleText).join("\n\n")
  return [
    ...(topic === undefined ? [] : [`There is no example of ${topic}.`]),
    ...topicsOf(served).map((name) => `examples("${name}"): ${all.filter((one) => one.topic === name).map((one) => one.title).join("; ")}`)
  ].join("\n")
}
