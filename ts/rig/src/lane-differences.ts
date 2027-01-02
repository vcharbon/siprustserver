/**
 * A lane's stated differences, the lane file's `[differences]` table
 * ({@link Table}): what its system under test is stated to do otherwise than
 * the reference a case was cut from, so that a cell shows such a difference
 * apart from a failure.
 *
 * Header names are read as RFC 3261 §7.3.1 reads them, letter case aside and
 * a compact form as its full name ({@link canonicalHeader}).
 */
import * as Schema from "effect/Schema"
import { Name, Text } from "./manifest-file.js"

/** The class of a difference on a header the lane does not judge and no class of its holds. */
export const UNJUDGED = "unjudged-header"

/** The headers that identify a dialog and order its requests (RFC 3261 §8.1.1, §12): every lane that states its judged headers judges them. */
export const DIALOG: ReadonlyArray<string> = ["from", "to", "call-id", "cseq"]

/** The shapes of case a lane may leave out, each a reading of the case's document. */
export const SHAPES = [
  "invite-resent-after-challenge"
] as const
export type Shape = (typeof SHAPES)[number]

/** The longest reason a difference states. */
export const REASON_CAP = 300

/** RFC 3261 §7.3.3 compact forms, and those of RFC 3515, 3841, 3892, 4028, 6665 and 8224, by their full names. */
const COMPACT: Readonly<Record<string, string>> = {
  a: "accept-contact",
  b: "referred-by",
  c: "content-type",
  d: "request-disposition",
  e: "content-encoding",
  f: "from",
  i: "call-id",
  j: "reject-contact",
  k: "supported",
  l: "content-length",
  m: "contact",
  o: "event",
  r: "refer-to",
  s: "subject",
  t: "to",
  u: "allow-events",
  v: "via",
  x: "session-expires",
  y: "identity"
}

/** The one spelling of a header name: lower case, a compact form as its full name. */
export const canonicalHeader = (name: string): string => {
  const lower = name.trim().toLowerCase()
  return COMPACT[lower] ?? lower
}

/** An RFC 3261 §25.1 token: a header name or an option tag. */
const Token = Schema.String.check(Schema.isPattern(/^[A-Za-z0-9.!%*_+`'~-]+$/, { title: "an RFC 3261 token" }))

const Reason = Text.check(Schema.isMaxLength(REASON_CAP))

const NamedShape = Schema.Struct({
  name: Name.annotateKey({ description: "What a cell calls this difference." }),
  header: Token.annotateKey({ description: "The header it is on, one the lane judges." }),
  adds: Schema.Array(Token).check(Schema.isMinLength(1)).annotateKey({ description: "The tokens the system adds to the list the reference carries there." }),
  reason: Reason.annotateKey({ description: `Why the system does so, which the cell shows; at most ${REASON_CAP} characters.` })
})

const LeftOutShape = Schema.Struct({
  shape: Schema.Literals(SHAPES).annotateKey({ description: "invite-resent-after-challenge: an INVITE sent again, with credentials, after a 401 or a 407." }),
  reason: Reason.annotateKey({ description: `Why the lane does not replay it, which the cell shows; at most ${REASON_CAP} characters.` })
})

const ClassShape = Schema.Struct({
  name: Name.annotateKey({ description: "What a cell calls a difference on one of these headers." }),
  headers: Schema.Array(Token).check(Schema.isMinLength(1)).annotateKey({ description: "Headers the lane does not judge, each in one class at most." }),
  reason: Reason.annotateKey({ description: `Why a difference on them is accepted, which the cell shows; at most ${REASON_CAP} characters.` })
})

/** The `[differences]` table as a lane file states it. */
export const Table = Schema.Struct({
  judged_headers: Schema.optionalKey(Schema.Array(Token)).annotateKey({ description: "The headers the lane judges, From, To, Call-ID and CSeq among them. A check that does not hold on any other header is a difference, not a failure. Every header is judged where absent." }),
  unjudged: Schema.optionalKey(Reason).annotateKey({ description: `Why a difference on a header that is not judged, and in no class, is accepted; required with \`judged_headers\`; at most ${REASON_CAP} characters.` }),
  classes: Schema.optionalKey(Schema.Array(ClassShape)).annotateKey({ description: "[[differences.classes]]: headers that are not judged, under a name and a reason of their own." }),
  named: Schema.optionalKey(Schema.Array(NamedShape)).annotateKey({ description: "[[differences.named]]: what the system is known to add to a judged header." }),
  leaves_out: Schema.optionalKey(Schema.Array(LeftOutShape)).annotateKey({ description: "[[differences.leaves_out]]: shapes of case the lane does not replay: such a cell is left out, never run." }),
  delta_list: Schema.optionalKey(Name).annotateKey({ description: "The lane list, <name>.json in the directory `[deltas] lists` of pack.toml, whose rules classify a cell's failures: one a rule accepts is a difference of that rule (ADR-0062)." })
})
export type Table = typeof Table.Type

/** A class of headers the lane does not judge, with the reason a difference on one of them is stated. */
export interface Class {
  readonly name: string
  /** The headers, canonical. */
  readonly headers: ReadonlySet<string>
  readonly reason: string
}

/** A known design difference on a judged header: the tokens the system adds to its list. */
export interface Named {
  readonly name: string
  /** The header, canonical. */
  readonly header: string
  readonly adds: ReadonlyArray<string>
  readonly reason: string
}

/** A shape of case the lane leaves out, and why. */
export interface LeftOut {
  readonly shape: Shape
  readonly reason: string
}

/** A lane's stated differences, read. */
export interface Differences {
  /** The headers the lane judges, canonical; undefined where it judges every header. */
  readonly judged: ReadonlySet<string> | undefined
  /** Why a difference on a header the lane does not judge and no class holds is stated; undefined where it judges every one. */
  readonly unjudged: string | undefined
  /** The classes of headers the lane does not judge, each with its own reason. */
  readonly classes: ReadonlyArray<Class>
  readonly named: ReadonlyArray<Named>
  readonly leavesOut: ReadonlyArray<LeftOut>
  /** The name of the lane list its cells' differences are classified by (ADR-0062); undefined where it names none. */
  readonly deltaList?: string
}

/** A lane stating no difference: every header judged, nothing named, nothing left out, no list. */
export const NONE: Differences = { judged: undefined, unjudged: undefined, classes: [], named: [], leavesOut: [] }

/** The difference a header the lane does not judge stands as: the class holding it, else {@link UNJUDGED}. */
export const unjudgedOf = (differences: Differences, header: string): { readonly difference: string; readonly reason: string } => {
  const holding = differences.classes.find((one) => one.headers.has(header))
  return holding === undefined
    ? { difference: UNJUDGED, reason: differences.unjudged ?? "" }
    : { difference: holding.name, reason: holding.reason }
}

/** The first value of `values` that stands twice under `key`, or undefined. */
const twiceOf = <A>(values: ReadonlyArray<A>, key: (value: A) => string): A | undefined =>
  values.find((value, i) => values.findIndex((other) => key(other) === key(value)) !== i)

/** Why `table` does not hold beyond its shape (`differences.<key>: …`), or undefined. */
export const meaningOf = (table: Table): string | undefined => {
  const judged = table.judged_headers
  if (judged !== undefined && table.unjudged === undefined) {
    return "differences.unjudged: a lane stating judged_headers states why a difference on any other header is accepted"
  }
  if (judged === undefined && table.unjudged !== undefined) {
    return "differences.judged_headers: unjudged states the reason for the headers a lane does not judge: state the ones it judges"
  }
  const classes = table.classes ?? []
  if (judged === undefined && classes.length > 0) {
    return "differences.judged_headers: a class holds headers the lane does not judge: state the ones it judges"
  }
  const twice = twiceOf(judged ?? [], canonicalHeader)
  if (twice !== undefined) return `differences.judged_headers: ${twice} stands twice (${canonicalHeader(twice)})`
  const judgedSet = judged === undefined ? undefined : new Set(judged.map(canonicalHeader))
  const dialogLeft = judgedSet === undefined ? [] : DIALOG.filter((header) => !judgedSet.has(header))
  if (dialogLeft.length > 0) {
    return `differences.judged_headers: a lane judges the headers of the dialog: ${dialogLeft.join(", ")} ${dialogLeft.length === 1 ? "is" : "are"} not judged`
  }
  const named = table.named ?? []
  const namedTwice = twiceOf(named, (one) => one.name)
  if (namedTwice !== undefined) return `differences.named: ${namedTwice.name} stands twice`
  const at = named.findIndex((one) => judgedSet !== undefined && !judgedSet.has(canonicalHeader(one.header)))
  if (at >= 0) {
    return `differences.named[${at}]: ${named[at]!.header} is not in judged_headers: a difference on it is the ${UNJUDGED} class's`
  }
  const taken = new Set([UNJUDGED, ...named.map((one) => one.name)])
  const held = new Set<string>()
  for (const [index, one] of classes.entries()) {
    if (taken.has(one.name)) return `differences.classes[${index}]: ${one.name} names another difference`
    taken.add(one.name)
    for (const header of one.headers) {
      const canonical = canonicalHeader(header)
      if (judgedSet?.has(canonical) === true) {
        return `differences.classes[${index}]: ${header} is in judged_headers: a class holds headers the lane does not judge`
      }
      if (held.has(canonical)) return `differences.classes[${index}]: ${header} stands in two classes`
      held.add(canonical)
    }
  }
  const left = twiceOf(table.leaves_out ?? [], (one) => one.shape)
  return left === undefined ? undefined : `differences.leaves_out: ${left.shape} stands twice`
}

/** `table`, a lane's `[differences]` that holds ({@link meaningOf}), read; {@link NONE} where the lane states none. */
export const differencesOf = (table: Table | undefined): Differences =>
  table === undefined ? NONE : {
    judged: table.judged_headers === undefined ? undefined : new Set(table.judged_headers.map(canonicalHeader)),
    unjudged: table.unjudged,
    classes: (table.classes ?? []).map((one) => ({ ...one, headers: new Set(one.headers.map(canonicalHeader)) })),
    named: (table.named ?? []).map((one) => ({ ...one, header: canonicalHeader(one.header) })),
    leavesOut: table.leaves_out ?? [],
    ...(table.delta_list === undefined ? {} : { deltaList: table.delta_list })
  }
