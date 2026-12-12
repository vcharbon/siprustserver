/**
 * A system's HEADER-DELTA FILE: the header deltas one system under test makes
 * against the capture, each declared per header, per message and per delta
 * (`@sip/contracts` `header-delta.ts`) with its reason, and the ticket where
 * the delta is a defect. A header row no lane rule accepts, matching a
 * declaration, classifies `declared`: visible, and passing.
 *
 * The file is `<sut>.json`, `{ "sut": <sut>, "declarations": [...] }`. A
 * declaration names a message with no wildcard: a request by its method (an
 * INVITE with `initial`, which no other method states), a response by its
 * status class and method. The loader refuses, naming the entry:
 *
 * - a file that is not JSON, not the schema, or whose `sut` is not its name;
 * - a header the policy does not know, or one the stack manages;
 * - a declaration whose every row an RFC MUST protects: its message wholly, and a delta that always breaches it;
 * - two declarations of one header, message and delta.
 *
 * At match time a protected message is carved out of a declaration that
 * covers it: a header lost, or moved off, on a status class never covers the
 * one status the RFC requires that header on.
 */
import { HeaderDelta } from "@sip/contracts"
import { Probe, Wire } from "@sip/pipeline"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import type { PlatformError } from "effect/PlatformError"
import * as Schema from "effect/Schema"
import * as path from "node:path"

/** The header-delta file of a system is not there. */
export class HeaderDeltasMissing extends Schema.TaggedError<HeaderDeltasMissing>()("DeltaRules.HeaderDeltasMissing", {
  file: Schema.String
}) {}

/** The file is there and the platform will not hand it over. */
export class HeaderDeltasUnreadable extends Schema.TaggedError<HeaderDeltasUnreadable>()(
  "DeltaRules.HeaderDeltasUnreadable",
  { file: Schema.String, cause: Schema.Defect() }
) {}

/** The file, or the declaration at `entry` (its index, -1 for the file), breaks one of the loader's refusals. */
export class HeaderDeltasCorrupt extends Schema.TaggedError<HeaderDeltasCorrupt>()("DeltaRules.HeaderDeltasCorrupt", {
  file: Schema.String,
  entry: Schema.Int,
  header: Schema.String,
  reason: Schema.String
}) {
  override get message(): string {
    const at = this.entry < 0 ? "" : ` declaration ${this.entry}${this.header === "" ? "" : ` (${this.header})`}`
    return `${this.file}${at}: ${this.reason}`
  }
}

/** Every way a header-delta file fails to load. */
export type HeaderDeltasError = HeaderDeltasMissing | HeaderDeltasUnreadable | HeaderDeltasCorrupt

const Text = Schema.String.check(Schema.isNonEmpty())

/** A SIP method, as a request line spells it. */
const Method = Schema.String.check(Schema.isPattern(/^[A-Z]+$/, { title: "an uppercase SIP method" }))

/** A request: its method, and for an INVITE whether it is the initial one. */
export const RequestMessage = Schema.Struct({
  request: Method,
  /** The initial INVITE (`true`) or a re-INVITE (`false`); stated on an INVITE alone. */
  initial: Schema.optionalKey(Schema.Boolean)
})

/** A response: its status class and the method of the request it answers. */
export const ResponseMessage = Schema.Struct({
  status: Schema.Literals(["1xx", "2xx", "3xx", "4xx", "5xx", "6xx"]),
  method: Method
})

export const Message = Schema.Union([RequestMessage, ResponseMessage])
export type Message = typeof Message.Type

/** One declared delta. */
export const Declaration = Schema.Struct({
  /** The header's name, any casing, the compact form included. */
  header: Text.annotate({ description: "The header's name, any casing, the compact form included." }),
  message: Message.annotate({
    description: "A request by its method (an INVITE with `initial`), or a response by its status class and its request's method."
  }),
  delta: HeaderDelta.HeaderDelta.annotate({
    description: "lost, relayed-onward (the header reached the system), moved (it never did), rewritten (both sides carry it)."
  }),
  /** Why the system makes this delta: its documented behaviour, or the defect. */
  reason: Text.annotate({ description: "Why the system makes this delta: its documented behaviour, or the defect." }),
  /** The ticket of a delta that is a defect, `KEY/N`. */
  ticket: Schema.optionalKey(
    Schema.String.check(Schema.isPattern(/^[a-z][a-z0-9-]*\/\d+$/, { title: "KEY/N" })).annotate({
      description: "The ticket of a delta that is a defect."
    })
  )
})
export interface Declaration extends Schema.Schema.Type<typeof Declaration> {}

/** A system's header-delta file. */
export const HeaderDeltaFile = Schema.Struct({
  /** The system the file declares, its file's name. */
  sut: Text,
  declarations: Schema.Array(Declaration)
})
export interface HeaderDeltaFile extends Schema.Schema.Type<typeof HeaderDeltaFile> {}

/**
 * The published JSON Schema of {@link HeaderDeltaFile} (draft 2020-12). It
 * states the shape alone: a header the policy does not know, one it holds
 * stack-managed, a wholly protected message and a repeated key are refused
 * at load ({@link loadHeaderDeltas}).
 */
export const jsonSchema = (): Record<string, unknown> => {
  const document = Schema.toJsonSchemaDocument(HeaderDeltaFile)
  return {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    title: "Header-delta file",
    description: "One system under test's declared header deltas against the capture, one entry per header, message and delta.",
    ...document.schema,
    ...(Object.keys(document.definitions).length === 0 ? {} : { $defs: document.definitions })
  }
}

/** {@link jsonSchema} as a committed file holds it. */
export const jsonSchemaText = (): string => `${JSON.stringify(jsonSchema(), null, 2)}\n`

const decodeFile = Schema.decodeUnknownEffect(HeaderDeltaFile, { onExcessProperty: "error" })

/**
 * How a system's message breaks an RFC MUST on one header: it leaves off a
 * header the RFC requires there (a `lost` delta, or a `moved` one the capture
 * alone carries), or states one the RFC marks not applicable there (a
 * `relayed-onward` delta, or a `moved` one the replay alone carries).
 */
export type Breach = "left-off" | "stated"

/**
 * A message an RFC MUST protects for one header and {@link Breach}: a request
 * by its method, or a response by one status or a status class, to `method`
 * or to any method where none is named.
 */
export interface ProtectedMessage {
  readonly header: string
  readonly breach: Breach
  readonly request?: string
  readonly status?: number | string
  readonly method?: string
  /** The clause, `RFC 3261 §8.2.1`. */
  readonly rfc: string
}

/** What a deployment holds a header-delta file against. */
export interface HeaderPolicy {
  /** Whether a declaration may name the header, by its canonical name. */
  readonly knows: (header: string) => boolean
  /** Whether the stack manages the header, by its canonical name: never declarable. */
  readonly stackManages: (header: string) => boolean
  readonly protected: ReadonlyArray<ProtectedMessage>
}

/** One system's loaded declarations, by {@link HeaderDelta.key}. */
export interface HeaderDeltas {
  readonly sut: string
  readonly file: string
  readonly byKey: ReadonlyMap<string, Declaration>
  /** The policy the file was held against: its protected messages carve matches. */
  readonly policy: HeaderPolicy
}

/** The message a declaration names, as {@link HeaderDelta.messageOf} spells a row's. */
export const messageText = (message: Message): string => {
  if ("status" in message) return `${message.status} to ${message.method}`
  if (message.request !== "INVITE") return message.request
  return message.initial === true ? "initial INVITE" : "re-INVITE"
}

/** A declaration's {@link HeaderDelta.key}. */
export const keyOfDeclaration = (declaration: Declaration): string =>
  HeaderDelta.key(Wire.canonicalName(declaration.header), messageText(declaration.message), declaration.delta)

/** The breach a row's sides make: the capture's header alone, or the replay's alone; undefined where both or neither carry it. */
const breachOf = (row: { readonly captured: ReadonlyArray<string>; readonly replayed: ReadonlyArray<string> }): Breach | undefined => {
  const captured = row.captured.length > 0
  const replayed = row.replayed.length > 0
  if (captured === replayed) return undefined
  return captured ? "left-off" : "stated"
}

/** The breach every row of `delta` makes; undefined for a delta whose rows go either way or none. */
const BREACH_OF_DELTA: Readonly<Partial<Record<HeaderDelta.HeaderDelta, Breach>>> = {
  lost: "left-off",
  "relayed-onward": "stated"
}

/** Whether `rule` protects a row of `header` making `breach` on the message `scope` (a probe's or a record's scope text). */
export const protects = (rule: ProtectedMessage, header: string, breach: Breach | undefined, scope: string): boolean => {
  if (rule.header !== header || rule.breach !== breach) return false
  const [kind, first, second] = scope.split(":")
  if (rule.request !== undefined) {
    return (kind === "request" && first === rule.request) || (kind === "initial-invite" && rule.request === "INVITE")
  }
  if (kind !== "response" || rule.status === undefined || (rule.method !== undefined && rule.method !== second)) return false
  const status = Number(first)
  return typeof rule.status === "number" ? status === rule.status : HeaderDelta.statusClass(status) === rule.status
}

/**
 * Whether `rule` protects every row `declaration` covers: its header, every
 * message it names, and a delta whose every row makes the rule's breach.
 */
const protectsWholly = (rule: ProtectedMessage, declaration: Declaration): boolean => {
  if (rule.header !== Wire.canonicalName(declaration.header) || rule.breach !== BREACH_OF_DELTA[declaration.delta]) return false
  const message = declaration.message
  if ("request" in message) return rule.request === message.request
  return rule.status === message.status && (rule.method === undefined || rule.method === message.method)
}

/** Why the declaration at `entry` refuses to load, given the keys `seen` earlier in its file; undefined where it loads. */
const refusalOf = (declaration: Declaration, policy: HeaderPolicy, seen: ReadonlySet<string>): string | undefined => {
  const header = Wire.canonicalName(declaration.header)
  if (!policy.knows(header)) return `header ${header} is no header this deployment knows`
  if (policy.stackManages(header)) return `header ${header} is managed by the stack, which no system file may declare`
  const message = declaration.message
  if ("request" in message && (message.request === "INVITE") !== (message.initial !== undefined)) {
    return message.request === "INVITE"
      ? "a declaration on an INVITE states `initial`: the initial INVITE apart from a re-INVITE"
      : `\`initial\` is stated on an INVITE alone, not on ${message.request}`
  }
  const rule = policy.protected.find((one) => protectsWholly(one, declaration))
  if (rule !== undefined) return `a ${declaration.delta} ${header} on ${messageText(message)} breaks ${rule.rfc}`
  const key = keyOfDeclaration(declaration)
  if (seen.has(key)) return `declared twice: ${key}`
  return undefined
}

/** The file of `sut`: `<beside>/<sut>.header-deltas.json` where `beside` holds one, else `<dir>/<sut>.json`. */
const fileOf = Effect.fn("DeltaRules.headerDeltasFile")(function* (sut: string, dir: string, beside: string | undefined) {
  if (beside !== undefined) {
    const own = path.join(beside, `${sut}.header-deltas.json`)
    const fs = yield* FileSystem.FileSystem
    if (yield* fs.exists(own).pipe(Effect.orElseSucceed(() => false))) return own
  }
  return path.join(dir, `${sut}.json`)
})

const readFailure = (file: string) => (error: PlatformError): HeaderDeltasMissing | HeaderDeltasUnreadable =>
  error.reason._tag === "NotFound" ? new HeaderDeltasMissing({ file }) : new HeaderDeltasUnreadable({ file, cause: error })

const corrupt = (file: string, reason: string, entry = -1, header = "") =>
  new HeaderDeltasCorrupt({ file, entry, header, reason })

/** Where a system's header-delta file is read from, and the policy it is held against. */
export interface HeaderDeltasSource {
  /** The directory holding `<sut>.json`. */
  readonly dir: string
  /** A directory whose `<sut>.header-deltas.json` stands in for it, where it holds one. */
  readonly beside?: string | undefined
  readonly policy: HeaderPolicy
}

/** Load and validate the header-delta file of `sut` from `source`. */
export const loadHeaderDeltas = Effect.fn("DeltaRules.loadHeaderDeltas")(function* (sut: string, source: HeaderDeltasSource) {
  const file = yield* fileOf(sut, source.dir, source.beside)
  const fs = yield* FileSystem.FileSystem
  const text = yield* fs.readFileString(file).pipe(Effect.mapError(readFailure(file)))
  const json = yield* Effect.try({ try: () => JSON.parse(text) as unknown, catch: (cause) => corrupt(file, `not JSON: ${String(cause)}`) })
  const parsed = yield* decodeFile(json).pipe(Effect.mapError((issue) => corrupt(file, String(issue))))
  if (parsed.sut !== sut) return yield* corrupt(file, `the file declares ${parsed.sut}, not ${sut}`)
  const byKey = new Map<string, Declaration>()
  for (const [entry, declaration] of parsed.declarations.entries()) {
    const reason = refusalOf(declaration, source.policy, new Set(byKey.keys()))
    if (reason !== undefined) return yield* corrupt(file, reason, entry, declaration.header)
    byKey.set(keyOfDeclaration(declaration), declaration)
  }
  return { sut, file, byKey, policy: source.policy } satisfies HeaderDeltas
})

/**
 * The declaration a header probe matches: its canonical name, message and
 * delta, outside every message the policy protects for that header and the
 * breach the probe makes; undefined for any other probe.
 */
export const declarationOf = (deltas: HeaderDeltas, probe: Probe.Probe): Declaration | undefined => {
  if (probe.kind !== "header") return undefined
  const header = Wire.canonicalName(probe.name)
  const scope = Probe.scopeText(probe.scope)
  const message = HeaderDelta.messageOf(scope)
  const delta = HeaderDelta.kindOf(probe)
  if (message === undefined || delta === undefined) return undefined
  if (deltas.policy.protected.some((rule) => protects(rule, header, breachOf(probe), scope))) return undefined
  return deltas.byKey.get(HeaderDelta.key(header, message, delta))
}
