/**
 * A system's HEADER-DELTA FILE: the header deltas one system under test makes
 * against the capture, each declared once for the headers, messages and
 * delta (`@sip/contracts` `header-delta.ts`) it holds for, with its reason,
 * and the ticket where the delta is a defect. A header row no lane rule
 * accepts, matching a declaration, classifies `declared`: visible, and
 * passing.
 *
 * The file is `<sut>.json`, `{ "sut": <sut>, "declarations": [...] }`. A
 * declaration names its headers (one, a list, or `"*"`), its message (a
 * request by its method, a response by its status class and method; each a
 * name, a list or `"any"`), its delta and, where stated, the side the
 * system's message goes `toward`. The initial INVITE stays apart from every
 * other request: a request set covers it only where `initial` says so. The
 * loader refuses, naming the entry:
 *
 * - a file that is not JSON, not the schema, or whose `sut` is not its name;
 * - a header named that the policy does not know, or one the stack manages;
 * - `initial` missing where the request set names INVITE, or stated where it
 *   names neither INVITE nor `"any"`;
 * - a named header on a named message an RFC MUST protects wholly for that delta.
 *
 * Declarations may overlap: a row takes the first declaration naming its
 * header, else the first `"*"` covering it. At match time a protected
 * message is carved out of every declaration: a header lost on a status class
 * never covers the one status the RFC requires that header on, and `"*"`
 * never covers a header the stack manages.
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

/** The wildcard of a declaration's `header`: every header the stack does not manage. */
export const ANY_HEADER = "*"

/** The wildcard of a declaration's methods and status classes. */
export const ANY = "any"

/** One value, a non-empty list of them, or {@link ANY}. */
const oneOrAny = <S extends Schema.Top>(item: S) => Schema.Union([Schema.Literal(ANY), item, Schema.NonEmptyArray(item)])

/** A SIP method, as a request line spells it. */
const Method = Schema.String.check(Schema.isPattern(/^[A-Z]+$/, { title: "an uppercase SIP method" }))

const StatusClass = Schema.Literals(["1xx", "2xx", "3xx", "4xx", "5xx", "6xx"])

/** Requests by their methods; an INVITE named or covered by `any` is the initial one only as `initial` says. */
export const RequestMessage = Schema.Struct({
  request: oneOrAny(Method),
  /**
   * Where `request` names INVITE, which one: the initial INVITE (`true`) or a
   * re-INVITE (`false`). Under `any`, `true` adds the initial INVITE to every
   * other request.
   */
  initial: Schema.optionalKey(Schema.Boolean)
})

/** Responses by their status classes and the methods of the requests they answer. */
export const ResponseMessage = Schema.Struct({
  status: oneOrAny(StatusClass),
  method: oneOrAny(Method)
})

export const Message = Schema.Union([RequestMessage, ResponseMessage])
export type Message = typeof Message.Type

/** The side a system's message goes to. */
export const Toward = Schema.Literals(["caller", "callee"])

/** One declared delta, over every header and message it names. */
export const Declaration = Schema.Struct({
  header: Schema.Union([Schema.Literal(ANY_HEADER), Text, Schema.NonEmptyArray(Text)]).annotate({
    description: "A header's name (any casing, the compact form included), a list of names, or \"*\": every header the stack does not manage."
  }),
  message: Message.annotate({
    description:
      "Requests by their methods (a method, a list or \"any\"; `initial` says which INVITE, and adds the initial INVITE to \"any\"), or responses by their status classes and their requests' methods (each one, a list or \"any\")."
  }),
  delta: HeaderDelta.HeaderDelta.annotate({
    description: "lost, relayed-onward (the header reached the system), moved (it never did), rewritten (both sides carry it)."
  }),
  toward: Schema.optionalKey(Toward.annotate({ description: "The side the system's message goes to; absent: either." })),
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
 * stack-managed, a misplaced `initial` and a wholly protected message are
 * refused at load ({@link loadHeaderDeltas}).
 */
export const jsonSchema = (): Record<string, unknown> => {
  const document = Schema.toJsonSchemaDocument(HeaderDeltaFile)
  return {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    title: "Header-delta file",
    description: "One system under test's declared header deltas against the capture, each stated once over the headers and messages it holds for.",
    ...document.schema,
    ...(Object.keys(document.definitions).length === 0 ? {} : { $defs: document.definitions })
  }
}

/** {@link jsonSchema} as a committed file holds it. */
export const jsonSchemaText = (): string => `${JSON.stringify(jsonSchema(), null, 2)}\n`

const decodeFile = Schema.decodeUnknownEffect(HeaderDeltaFile, { onExcessProperty: "error" })

/**
 * A message an RFC MUST protects for one header and delta: the header the RFC
 * requires there, `lost`, or one it marks not applicable there,
 * `relayed-onward`. A request by its method, or a response by one status or
 * a status class, to `method` or to any method where none is named.
 */
export interface ProtectedMessage {
  readonly header: string
  readonly delta: HeaderDelta.HeaderDelta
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
  /** The headers the stack manages, canonical: never declarable, never covered by `"*"`. */
  readonly stackManaged: ReadonlySet<string>
  readonly protected: ReadonlyArray<ProtectedMessage>
}

/** One system's loaded declarations, in its file's order. */
export interface HeaderDeltas {
  readonly sut: string
  readonly file: string
  readonly declarations: ReadonlyArray<Declaration>
  /** The policy the file was held against: its stack-managed headers and protected messages carve matches. */
  readonly policy: HeaderPolicy
}

/** One value, a list, or {@link ANY}, as a list; undefined for `any`. */
const listOf = <A extends string>(value: A | typeof ANY | ReadonlyArray<A>): ReadonlyArray<A> | undefined =>
  value === ANY ? undefined : typeof value === "string" ? [value as A] : value

/** The canonical names a declaration's `header` names; undefined for `"*"`. */
const headersOf = (declaration: Declaration): ReadonlyArray<string> | undefined =>
  declaration.header === ANY_HEADER ? undefined : listOf(declaration.header)?.map(Wire.canonicalName)

/** A message as a row's {@link HeaderDelta.messageOf} text names it. */
type MessageAt =
  | { readonly kind: "request"; readonly method: string; readonly initial: boolean }
  | { readonly kind: "response"; readonly status: string; readonly method: string }

/** The message a {@link HeaderDelta.messageOf} text names; undefined for any other text. */
const messageAt = (text: string): MessageAt | undefined => {
  if (text === "initial INVITE") return { kind: "request", method: "INVITE", initial: true }
  if (text === "re-INVITE") return { kind: "request", method: "INVITE", initial: false }
  const response = /^([1-6]xx) to ([A-Z]+)$/.exec(text)
  if (response !== null) return { kind: "response", status: response[1]!, method: response[2]! }
  return /^[A-Z]+$/.test(text) ? { kind: "request", method: text, initial: false } : undefined
}

/** Whether a declaration's message covers `at`, the initial INVITE apart. */
const coversMessage = (message: Message, at: MessageAt): boolean => {
  if ("request" in message) {
    if (at.kind !== "request") return false
    const methods = listOf(message.request)
    if (methods === undefined) return !(at.method === "INVITE" && at.initial) || message.initial === true
    return methods.includes(at.method) && (at.method !== "INVITE" || at.initial === (message.initial === true))
  }
  if (at.kind !== "response") return false
  const statuses = listOf(message.status)
  const methods = listOf(message.method)
  return (statuses === undefined || statuses.includes(at.status as typeof StatusClass.Type)) &&
    (methods === undefined || methods.includes(at.method))
}

/** Whether a probe's leg direction is the side `toward` names; a declaration stating none takes either. */
const goesToward = (declaration: Declaration, direction: string | undefined): boolean =>
  declaration.toward === undefined || direction === `to-${declaration.toward}`

/** Whether `declaration` covers a row of canonical `header`, message text `message` and `delta`, `toward` aside. */
const coversRow = (policy: HeaderPolicy, declaration: Declaration, header: string, message: string, delta: HeaderDelta.HeaderDelta) => {
  if (declaration.delta !== delta) return false
  const headers = headersOf(declaration)
  if (headers === undefined ? policy.stackManaged.has(header) : !headers.includes(header)) return false
  const at = messageAt(message)
  return at !== undefined && coversMessage(declaration.message, at)
}

/** The text a declaration's message reads as: `4xx, 5xx to INVITE`, `any request`, `ACK, BYE`. */
export const messageText = (message: Message): string => {
  const names = (value: string | ReadonlyArray<string>): string => (typeof value === "string" ? value : value.join(", "))
  if ("status" in message) {
    const statuses = message.status === ANY ? "any status" : names(message.status)
    return `${statuses} to ${message.method === ANY ? "any request" : names(message.method)}`
  }
  if (message.request === ANY) return message.initial === true ? "any request" : "any request but the initial INVITE"
  const methods = listOf(message.request) ?? []
  const invite = message.initial === true ? "initial INVITE" : "re-INVITE"
  return methods.map((method) => (method === "INVITE" ? invite : method)).join(", ")
}

/** The text a declaration's headers read as: their names, or `*`. */
export const headerText = (declaration: Declaration): string =>
  declaration.header === ANY_HEADER ? ANY_HEADER : (listOf(declaration.header) ?? []).join(", ")

/** One line naming a declaration: `<headers>|<message>|<delta>`, its `toward` after. */
export const declarationText = (declaration: Declaration): string =>
  `${headerText(declaration)}|${messageText(declaration.message)}|${declaration.delta}${
    declaration.toward === undefined ? "" : ` toward ${declaration.toward}`
  }`

/** Whether `rule` protects a row of `header`, `delta`, on the message `scope` (a probe's or a record's scope text). */
export const protects = (rule: ProtectedMessage, header: string, delta: HeaderDelta.HeaderDelta, scope: string): boolean => {
  if (rule.header !== header || rule.delta !== delta) return false
  const [kind, first, second] = scope.split(":")
  if (rule.request !== undefined) {
    return (kind === "request" && first === rule.request) || (kind === "initial-invite" && rule.request === "INVITE")
  }
  if (kind !== "response" || rule.status === undefined || (rule.method !== undefined && rule.method !== second)) return false
  const status = Number(first)
  return typeof rule.status === "number" ? status === rule.status : HeaderDelta.statusClass(status) === rule.status
}

/** Whether `rule` protects, for `header`, one whole message a declaration names; never one a set under `any` covers. */
const protectsWholly = (rule: ProtectedMessage, header: string, declaration: Declaration): boolean => {
  if (rule.header !== header || rule.delta !== declaration.delta) return false
  const message = declaration.message
  if ("request" in message) return listOf(message.request)?.includes(rule.request ?? "") ?? false
  const statuses = listOf(message.status)
  const methods = listOf(message.method)
  if (statuses === undefined || methods === undefined || !statuses.some((status) => status === rule.status)) return false
  return rule.method === undefined || methods.includes(rule.method)
}

/** Why a declaration refuses to load; undefined where it loads. */
const refusalOf = (declaration: Declaration, policy: HeaderPolicy): string | undefined => {
  const headers = headersOf(declaration) ?? []
  const unknown = headers.find((header) => !policy.knows(header))
  if (unknown !== undefined) return `header ${unknown} is no header this deployment knows`
  const managed = headers.find((header) => policy.stackManaged.has(header))
  if (managed !== undefined) return `header ${managed} is managed by the stack, which no system file may declare`
  const message = declaration.message
  if ("request" in message) {
    const methods = listOf(message.request)
    if (methods?.includes("INVITE") === true && message.initial === undefined) {
      return "a declaration naming INVITE states `initial`: the initial INVITE apart from a re-INVITE"
    }
    if (methods !== undefined && !methods.includes("INVITE") && message.initial !== undefined) {
      return `\`initial\` is stated where INVITE or "any" is named, not on ${methods.join(", ")}`
    }
  }
  for (const header of headers) {
    const rule = policy.protected.find((one) => protectsWholly(one, header, declaration))
    if (rule !== undefined) return `a ${declaration.delta} ${header} on ${messageText(message)} breaks ${rule.rfc}`
  }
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
  for (const [entry, declaration] of parsed.declarations.entries()) {
    const reason = refusalOf(declaration, source.policy)
    if (reason !== undefined) return yield* corrupt(file, reason, entry, headerText(declaration))
  }
  return { sut, file, declarations: parsed.declarations, policy: source.policy } satisfies HeaderDeltas
})

/**
 * The declaration a header probe matches: its canonical name, message, delta
 * and leg direction, outside every message the policy protects for that
 * header and delta; the first naming its header, else the first `"*"`;
 * undefined for any other probe. A probe on no leg matches no declaration
 * stating `toward`.
 */
export const declarationOf = (deltas: HeaderDeltas, probe: Probe.Probe): Declaration | undefined => {
  if (probe.kind !== "header") return undefined
  const header = Wire.canonicalName(probe.name)
  const scope = Probe.scopeText(probe.scope)
  const message = HeaderDelta.messageOf(scope)
  const delta = HeaderDelta.kindOf(probe)
  if (message === undefined || delta === undefined) return undefined
  if (deltas.policy.protected.some((rule) => protects(rule, header, delta, scope))) return undefined
  const covering = deltas.declarations.filter((one) =>
    coversRow(deltas.policy, one, header, message, delta) && goesToward(one, probe.leg?.direction)
  )
  return covering.find((one) => one.header !== ANY_HEADER) ?? covering[0]
}

/**
 * Whether `declaration` covers a declared row's {@link HeaderDelta.key}
 * (`<header>|<message>|<delta>`): what the unused-declarations count reads.
 * The key carries no leg, so `toward` is not read.
 */
export const coversKey = (deltas: HeaderDeltas, declaration: Declaration, key: string): boolean => {
  const [header, message, delta] = key.split("|")
  if (header === undefined || message === undefined || delta === undefined) return false
  return coversRow(deltas.policy, declaration, header, message, delta as HeaderDelta.HeaderDelta)
}
