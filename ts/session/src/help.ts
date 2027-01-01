/** What `help` and `examples` print, made of the modules' declarations and of how a session behaves. */
import type { ModuleText } from "./module-text.ts"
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

const firstSentence = (doc: string): string => /^.*?\.(?=\s|$)/.exec(doc)?.[0] ?? doc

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

const importLines = (imports: ReadonlyArray<ModuleText>): ReadonlyArray<string> =>
  imports.length === 0 ? [] : [
    "Modules to import by name, in the code and in a file of the workspace. help(\"<name>\") gives what one declares:",
    ...imports.map(({ name, summary }) => `  ${name}: ${firstSentence(summary)}`),
    ""
  ]

const formatLines = (formats: ReadonlyArray<ModuleText>): ReadonlyArray<string> =>
  formats.length === 0 ? [] : [
    "Files of the workspace and of its pack. help(\"<name>\") gives what one may state, each key with its description:",
    ...formats.map(({ name, summary }) => `  ${name}: ${firstSentence(summary)}`),
    ""
  ]

/** What `help` gives by name beside the functions. */
export interface Texts {
  readonly imports: ReadonlyArray<ModuleText>
  readonly formats: ReadonlyArray<ModuleText>
}

const overview = (served: ReadonlyArray<Served>, { formats, imports }: Texts): string =>
  [
    LANGUAGE,
    "",
    ...served.flatMap((one) => [...moduleLines(one), ""]),
    ...importLines(imports),
    ...formatLines(formats),
    `help(name) gives a function's declaration. examples(topic) gives code: ${topicsOf(served).join(", ")}. Both take several names: print(help("wait", "output")).`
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

/** What {@link helpText} and {@link examplesText} answer. */
export interface Told {
  /** The call as an agent writes it. */
  readonly asked: string
  readonly text: string
}

const toldOf = (name: "help" | "examples", about: ReadonlyArray<string>, text: string): Told => ({
  asked: `${name}(${about.map((one) => JSON.stringify(one)).join(", ")})`,
  text
})

/** The name `about` has among the functions, the modules to import and the files, and its declaration; `about` is a function or a name. */
const declaredText = (served: ReadonlyArray<Served>, { formats, imports }: Texts, about: unknown): readonly [name: string, text: string] => {
  const texts = [...imports, ...formats]
  const named = texts.find(({ name }) => name === about)
  if (named !== undefined) return [named.name, `${named.summary}\n\n${named.declarations()}`]
  for (const { functions, text } of served) {
    const member = withGroups(text.members).find((one) => one.name === about || (typeof about !== "string" && valueAt(functions, one.name) === about))
    if (member !== undefined) return [member.name, declarationOf(member, text)]
  }
  const names = [...served.flatMap(({ text }) => flat(text.members).map((member) => member.name)), ...texts.map(({ name }) => name)]
  return [String(about), `The session offers no such function. It has ${names.join(", ")}.`]
}

/** What `help(...about)` tells: of each function, module to import or file, or of the session where it names none. */
export const helpText = (served: ReadonlyArray<Served>, texts: Texts, about: ReadonlyArray<unknown>): Told => {
  if (about.length === 0) return toldOf("help", [], overview(served, texts))
  const found = about.map((one) => declaredText(served, texts, one))
  return toldOf("help", found.map(([name]) => name), found.map(([, text]) => text).join("\n\n"))
}

const exampleText = (example: Example): string => `// ${example.title}\n${example.code.trim()}`

const topicText = (served: ReadonlyArray<Served>, topic: string | undefined): string => {
  const all = served.flatMap(({ module }) => module.examples)
  const found = all.filter((example) => example.topic === topic)
  if (found.length > 0) return found.map(exampleText).join("\n\n")
  return [
    ...(topic === undefined ? [] : [`There is no example of ${topic}.`]),
    ...topicsOf(served).map((name) => `examples("${name}"): ${all.filter((one) => one.topic === name).map((one) => one.title).join("; ")}`)
  ].join("\n")
}

/** What `examples(...topics)` tells: the examples of each, or the topics where it names none. */
export const examplesText = (served: ReadonlyArray<Served>, topics: ReadonlyArray<string>): Told =>
  toldOf("examples", topics, topics.length === 0 ? topicText(served, undefined) : topics.map((topic) => topicText(served, topic)).join("\n\n"))
