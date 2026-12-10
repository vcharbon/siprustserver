/**
 * The session origin (RFC 4566 §5.2 `o=`) of a description, and whether the
 * origins a capture and a replay carry on one leg are an origin the replayed
 * endpoint MINTS, read the same way on both sides.
 *
 * An endpoint that opens a session picks its sess-id and first sess-version
 * itself (§5.2 suggests an NTP timestamp), so no replay reproduces those two
 * numbers. Every other field of the line, and every number of an origin the
 * endpoint only relays, is reproducible and compared byte for byte.
 *
 * An origin is MINTED on a side when no description that side drove into the
 * endpoint carries its identity (username, sess-id, nettype, addrtype,
 * address): the capture's sends for the captured side, the run's own sends for
 * the replayed side. {@link readOrigins} reads one cell's description pairs
 * and admits a pair only when both origins are minted, differ in the two
 * numbers alone, keep a one-to-one pairing of origin identities across the
 * cell (a session the capture keeps, the replay keeps, on whichever leg; a
 * session the capture changes, the replay changes; one offer the replay sends
 * unchanged to sequential targets, each after the previous dialog ended, pairs
 * anew on each), and step sess-version by
 * the same amount since that session's previous description, each side in its
 * OWN order: the capture's by the flow, the replay's by its wire (RFC 3264
 * §8). A session's first description opens in the same form on both sides
 * (sess-version equal to sess-id on both or on neither).
 *
 * The complementary reading is per leg: where the capture's description keeps
 * the identity its previous one on that leg carried, and the replay's breaks
 * RFC 3264 §8 against its own previous one there — another identity, or a
 * sess-version step that is neither +1 nor 0 over an unchanged description —
 * {@link notContinued} reads it as the replayed endpoint breaking the session
 * it holds toward that peer. {@link versionStepOne} reads the converse: the
 * replay steps by one, or repeats its version for an unchanged description,
 * where the capture's version stands higher. {@link breakMended} reads the
 * converse of a break: the capture's chain on the leg breaks RFC 3264 §8 where
 * the replay's keeps the session that peer holds.
 */

/** One parsed `o=` line: the two numbers apart from the fields every run reproduces. */
export interface Origin {
  readonly username: string
  readonly sessId: bigint
  readonly sessVersion: bigint
  /** `<nettype> <addrtype> <unicast-address>`, as written. */
  readonly network: string
}

const ORIGIN_LINE = /^o=[^\r\n]*/m
const ORIGIN_LINES = /^o=[^\r\n]*/gm
const NUMBER = /^[0-9]+$/

/** One `o=` line read as six fields with numeric sess-id and sess-version; undefined otherwise. */
export const parseOrigin = (line: string): Origin | undefined => {
  const fields = line.slice(2).trimEnd().split(" ")
  if (fields.length !== 6) return undefined
  const [username, id, version, nettype, addrtype, address] = fields as [string, string, string, string, string, string]
  if (!NUMBER.test(id) || !NUMBER.test(version)) return undefined
  return { username, sessId: BigInt(id), sessVersion: BigInt(version), network: `${nettype} ${addrtype} ${address}` }
}

/** The origin of a session description's text: its first `o=` line; undefined where it states none readable. */
export const originOf = (text: string): Origin | undefined => {
  const line = ORIGIN_LINE.exec(text)?.[0]
  return line === undefined ? undefined : parseOrigin(line)
}

/** The identity §5.2 makes globally unique: every field but sess-version. */
export const identityOf = (origin: Origin): string => `${origin.username} ${origin.sessId} ${origin.network}`

/** The identities of every readable `o=` line the texts carry. */
export const identitiesIn = (texts: Iterable<string>): ReadonlySet<string> => {
  const out = new Set<string>()
  for (const text of texts) {
    for (const line of text.match(ORIGIN_LINES) ?? []) {
      const origin = parseOrigin(line)
      if (origin !== undefined) out.add(identityOf(origin))
    }
  }
  return out
}

/** The identities each side drove into the replayed endpoint. */
export interface Driven {
  readonly captured: ReadonlySet<string>
  readonly replayed: ReadonlySet<string>
}

/** One captured/replayed description pair, with where it sits in each side's own order. */
export interface Sighting {
  readonly captured: string
  readonly replayed: string
  /** Its place in the capture's order: the flow step's position. */
  readonly capturedAt: number
  /** Its place in the replay's order: the wire position of its reception. */
  readonly replayedAt: number
  /** The leg that received it. */
  readonly leg: number
  /** Whether it rides a dialog-opening INVITE; absent reads as not. */
  readonly opens?: boolean
  /** Every dialog its leg opened on the wire (`bodyProbes`); absent reads as none. */
  readonly legDialogs?: ReadonlyArray<LegDialog>
  /** The early dialog its step names on a leg that rang under two forks (Flow `early`); absent where it names none. */
  readonly early?: string
}

/**
 * One dialog a leg opened: the wire position of its dialog-opening INVITE,
 * and of the message that ended it, absent while it never ended.
 */
export interface LegDialog {
  readonly openedAt: number
  readonly endedAt?: number
}

/**
 * The run of sightings an identity's pairing holds: its first sighting, and
 * the leg every sighting of it rode, `undefined` once they spread over two.
 */
interface Episode {
  readonly opener: number
  readonly leg: number | undefined
}

/**
 * Whether `next` reopens, on a new leg, the identity `episode` held: a
 * sequential search's next target sent the very offer the previous one got.
 * Both open their dialog with an INVITE carrying the same replayed
 * description, and the previous episode stayed on one leg every dialog of
 * which, opened before `next` arrived, also ended before it, so the two
 * sessions never coexist (RFC 4566 §5.2).
 */
const reopens = (sightings: ReadonlyArray<Sighting>, episode: Episode, next: number): boolean => {
  const opener = sightings[episode.opener]!
  const s = sightings[next]!
  const earlier = (opener.legDialogs ?? []).filter((d) => d.openedAt < s.replayedAt)
  return s.opens === true && opener.opens === true && episode.leg !== undefined && episode.leg !== s.leg &&
    earlier.length > 0 && earlier.every((d) => d.endedAt !== undefined && d.endedAt < s.replayedAt) &&
    opener.replayed === s.replayed
}

/** Each sighting's predecessor on its own side: the index of the same identity's previous one in `order`. */
const predecessors = (
  identities: ReadonlyArray<string | undefined>,
  order: ReadonlyArray<number>
): ReadonlyArray<number | undefined> => {
  const out: Array<number | undefined> = identities.map(() => undefined)
  const last = new Map<string, number>()
  for (const at of order) {
    const identity = identities[at]
    if (identity === undefined) continue
    out[at] = last.get(identity)
    last.set(identity, at)
  }
  return out
}

const orderBy = (sightings: ReadonlyArray<Sighting>, key: (s: Sighting) => number): ReadonlyArray<number> =>
  sightings.map((_, at) => at).sort((a, b) => key(sightings[a]!) - key(sightings[b]!) || a - b)

/**
 * Whether each sighting's origins are a minted origin and its counterpart.
 * Every pair whose origins parse takes part in the pairing and the steps,
 * admitted or not, so a pair is held to every session the cell shows. A
 * replayed identity that {@link reopens} on a new leg pairs anew there, with
 * a captured identity no pair holds yet, as a session's first description.
 */
export const readOrigins = (sightings: ReadonlyArray<Sighting>, driven: Driven): ReadonlyArray<boolean> => {
  const left = sightings.map((s) => originOf(s.captured))
  const right = sightings.map((s) => originOf(s.replayed))
  const parsed = (at: number): boolean => left[at] !== undefined && right[at] !== undefined
  const leftId = left.map((o, at) => (o === undefined || !parsed(at) ? undefined : identityOf(o)))
  const rightId = right.map((o, at) => (o === undefined || !parsed(at) ? undefined : identityOf(o)))
  const byReplay = orderBy(sightings, (s) => s.replayedAt)
  const beforeLeft = predecessors(leftId, orderBy(sightings, (s) => s.capturedAt))
  const beforeRight = predecessors(rightId, byReplay)
  // The pairing is one-to-one over each episode of a replayed identity; the
  // replay's order says which pair a broken pairing is charged to.
  const paired: Array<boolean> = sightings.map(() => false)
  const reopened = new Set<number>()
  const toReplayed = new Map<string, string>()
  const toCaptured = new Map<string, string>()
  const episodes = new Map<string, Episode>()
  for (const at of byReplay) {
    const l = leftId[at]
    const r = rightId[at]
    if (l === undefined || r === undefined) continue
    const episode = episodes.get(r)
    const held = toCaptured.get(r)
    if (episode !== undefined && held !== undefined && held !== l && !toReplayed.has(l) && reopens(sightings, episode, at)) {
      toCaptured.set(r, l)
      episodes.delete(r)
      reopened.add(at)
    }
    paired[at] = (toReplayed.get(l) ?? r) === r && (toCaptured.get(r) ?? l) === l
    if (!toReplayed.has(l)) toReplayed.set(l, r)
    if (!toCaptured.has(r)) toCaptured.set(r, l)
    const current = episodes.get(r)
    episodes.set(r, current === undefined
      ? { opener: at, leg: sightings[at]!.leg }
      : { opener: current.opener, leg: current.leg === sightings[at]!.leg ? current.leg : undefined })
  }
  return sightings.map((_, at) => {
    const a = left[at]
    const b = right[at]
    if (a === undefined || b === undefined) return false
    const pa = beforeLeft[at]
    const pb = reopened.has(at) ? undefined : beforeRight[at]
    const stepped = pa === undefined || pb === undefined
      ? pa === pb && (a.sessVersion === a.sessId) === (b.sessVersion === b.sessId)
      : a.sessVersion - left[pa]!.sessVersion === b.sessVersion - right[pb]!.sessVersion
    return paired[at]! &&
      stepped &&
      a.username === b.username &&
      a.network === b.network &&
      !driven.captured.has(identityOf(a)) &&
      !driven.replayed.has(identityOf(b))
  })
}

/** A description's text with its `o=` line taken out: what a sess-version counts. */
const withoutOrigin = (text: string): string => text.replace(ORIGIN_LINE, "")

/** Each sighting's previous one on its leg in the order `key` gives; undefined for the leg's first. */
const previousOnLeg = (
  sightings: ReadonlyArray<Sighting>,
  key: (s: Sighting) => number
): ReadonlyArray<number | undefined> => {
  const out: Array<number | undefined> = sightings.map(() => undefined)
  const last = new Map<number, number>()
  for (const at of orderBy(sightings, key)) {
    const leg = sightings[at]!.leg
    out[at] = last.get(leg)
    last.set(leg, at)
  }
  return out
}

/**
 * Whether each sighting is a session the capture keeps on its leg and the
 * replay breaks (RFC 3264 §8): the capture's previous sighting on the leg
 * (capture order) carries the same identity, and against the replay's
 * previous one there (replay order) the replayed description carries another
 * identity, or steps sess-version by neither +1 nor 0 over an unchanged
 * description. A side whose origin does not parse, here or at the
 * predecessor, reads nothing.
 */
export const notContinued = (sightings: ReadonlyArray<Sighting>): ReadonlyArray<boolean> => {
  const left = sightings.map((s) => originOf(s.captured))
  const right = sightings.map((s) => originOf(s.replayed))
  const beforeLeft = previousOnLeg(sightings, (s) => s.capturedAt)
  const beforeRight = previousOnLeg(sightings, (s) => s.replayedAt)
  return sightings.map((_, at) => {
    const a = left[at]
    const b = right[at]
    const pa = beforeLeft[at]
    const pb = beforeRight[at]
    const priorA = pa === undefined ? undefined : left[pa]
    const priorB = pb === undefined ? undefined : right[pb]
    if (a === undefined || b === undefined || priorA === undefined || priorB === undefined) return false
    if (identityOf(priorA) !== identityOf(a)) return false
    if (identityOf(priorB) !== identityOf(b)) return true
    const step = b.sessVersion - priorB.sessVersion
    const unchanged = withoutOrigin(sightings[at]!.replayed) === withoutOrigin(sightings[pb!]!.replayed)
    return !(step === 1n || (step === 0n && unchanged))
  })
}

/**
 * Whether each sighting is a sess-version the capture skips where the replay
 * steps by one (RFC 3264 §8): the two origins differ in sess-version alone,
 * the replayed one is exactly one above the replay's previous description of
 * that origin identity on the leg (replay order), or equal to it over an
 * unchanged description, and the captured one is above the replayed one. A description with no previous one of its identity
 * on the leg reads nothing.
 */
export const versionStepOne = (sightings: ReadonlyArray<Sighting>): ReadonlyArray<boolean> => {
  const right = sightings.map((s) => originOf(s.replayed))
  const before: Array<number | undefined> = sightings.map(() => undefined)
  const last = new Map<string, number>()
  for (const at of orderBy(sightings, (s) => s.replayedAt)) {
    const origin = right[at]
    if (origin === undefined) continue
    const key = `${sightings[at]!.leg} ${identityOf(origin)}`
    before[at] = last.get(key)
    last.set(key, at)
  }
  return sightings.map((s, at) => {
    const a = originOf(s.captured)
    const b = right[at]
    const prior = before[at]
    if (a === undefined || b === undefined || prior === undefined) return false
    const step = b.sessVersion - right[prior]!.sessVersion
    const unchanged = withoutOrigin(s.replayed) === withoutOrigin(sightings[prior]!.replayed)
    return identityOf(a) === identityOf(b) &&
      (step === 1n || (step === 0n && unchanged)) &&
      a.sessVersion > b.sessVersion
  })
}

/**
 * Whether each sighting is a break of the capture's session the replay mends
 * (RFC 3264 §8), within one dialog of the leg: a dialog-opening INVITE starts
 * the leg anew on both sides. The capture's chain on the leg (capture order)
 * breaks at this sighting or an earlier one: against its previous sighting
 * there, another identity, a lower sess-version, or the same sess-version over
 * a changed description. The replay's chain on the leg (replay order) keeps
 * its session at every sighting from its first to this one: its previous
 * one's identity, sess-version +1 over a changed description or equal over an
 * unchanged one; +1 over an unchanged one only where the replayed origin is
 * the captured one, the author's own step relayed as written. A leg's first
 * sighting, an origin that does not parse here or at either side's
 * predecessor, and a leg whose steps name early dialogs read nothing.
 */
export const breakMended = (sightings: ReadonlyArray<Sighting>): ReadonlyArray<boolean> => {
  const left = sightings.map((s) => originOf(s.captured))
  const right = sightings.map((s) => originOf(s.replayed))
  const opener = (at: number): boolean => sightings[at]!.opens === true
  const beforeLeft = previousOnLeg(sightings, (s) => s.capturedAt).map((p, at) => (opener(at) ? undefined : p))
  const beforeRight = previousOnLeg(sightings, (s) => s.replayedAt).map((p, at) => (opener(at) ? undefined : p))
  const forked = new Set(sightings.filter((s) => s.early !== undefined).map((s) => s.leg))
  const changed = (side: "captured" | "replayed", at: number, prior: number): boolean =>
    withoutOrigin(sightings[at]![side]) !== withoutOrigin(sightings[prior]![side])
  const capturedPrior = (at: number): Origin | undefined => {
    const pa = beforeLeft[at]
    return pa === undefined ? undefined : left[pa]
  }
  const capturedBreaks = (at: number): boolean => {
    const a = left[at]
    const prior = capturedPrior(at)
    if (a === undefined || prior === undefined) return false
    return identityOf(a) !== identityOf(prior) || a.sessVersion < prior.sessVersion ||
      (a.sessVersion === prior.sessVersion && changed("captured", at, beforeLeft[at]!))
  }
  const relayed = (at: number): boolean => {
    const a = left[at]
    const b = right[at]
    return a !== undefined && b !== undefined && identityOf(a) === identityOf(b) && a.sessVersion === b.sessVersion
  }
  const replayKeeps = (at: number): boolean => {
    const pb = beforeRight[at]
    const b = right[at]
    const prior = pb === undefined ? undefined : right[pb]
    if (b === undefined || prior === undefined || identityOf(b) !== identityOf(prior)) return false
    const step = b.sessVersion - prior.sessVersion
    return changed("replayed", at, pb!) ? step === 1n : step === 0n || (step === 1n && relayed(at))
  }
  const broken: Array<boolean> = sightings.map(() => false)
  const brokenOn = new Set<number>()
  for (const at of orderBy(sightings, (s) => s.capturedAt)) {
    const leg = sightings[at]!.leg
    if (opener(at)) brokenOn.delete(leg)
    if (capturedBreaks(at)) brokenOn.add(leg)
    broken[at] = brokenOn.has(leg)
  }
  const kept: Array<boolean> = sightings.map(() => false)
  const lostOn = new Set<number>()
  for (const at of orderBy(sightings, (s) => s.replayedAt)) {
    const leg = sightings[at]!.leg
    const first = beforeRight[at] === undefined
    if (first) lostOn.delete(leg)
    else if (!replayKeeps(at)) lostOn.add(leg)
    kept[at] = !first && !lostOn.has(leg)
  }
  return sightings.map((s, at) =>
    !forked.has(s.leg) && left[at] !== undefined && capturedPrior(at) !== undefined && broken[at]! && kept[at]!
  )
}

/**
 * How one description pair's origins read: an origin the replayed endpoint
 * mints and its counterpart, a session the replay breaks (RFC 3264 §8) on a
 * leg where the capture keeps it, a sess-version the capture skips where the
 * replay steps by one or repeats its version, a break of the capture's
 * session the replay mends, or none of these (`undefined`).
 */
export type OriginReading = "minted" | "not-continued" | "version-step-one" | "break-mended" | undefined

/**
 * Every sighting's reading: {@link readOrigins}, else {@link notContinued},
 * else {@link versionStepOne}, else {@link breakMended}.
 */
export const readings = (sightings: ReadonlyArray<Sighting>, driven: Driven): ReadonlyArray<OriginReading> => {
  const minted = readOrigins(sightings, driven)
  const broken = notContinued(sightings)
  const stepped = versionStepOne(sightings)
  const mended = breakMended(sightings)
  return sightings.map((_, at) =>
    minted[at] ? "minted" : broken[at] ? "not-continued" : stepped[at] ? "version-step-one" : mended[at] ? "break-mended" : undefined
  )
}

/**
 * The origin reading of one reception, as the body confrontation asks it: one
 * `read` per description pair the reception carries, in the order it carries
 * them.
 */
export interface Reception {
  readonly read: (captured: string, replayed: string) => OriginReading
}

/**
 * Where a reception sits in each side's own order, the leg that received it,
 * that leg's dialogs, and the early dialog its step names, if any.
 */
export interface Place {
  readonly capturedAt: number
  readonly replayedAt: number
  readonly leg: number
  readonly opens: boolean
  readonly legDialogs: ReadonlyArray<LegDialog>
  readonly early?: string
}

/**
 * The two passes of a cell's origin reading over one deterministic walk of
 * its receptions: `collecting` notes every pair and answers nothing, then
 * `answering` answers the same walk, call for call, from {@link readings}.
 */
export interface Ledger {
  readonly at: (place: Place) => Reception
}

/** The first pass: every pair noted, in walk order. */
export const collecting = (into: Array<Sighting>): Ledger => ({
  at: (place) => ({
    read: (captured, replayed) => {
      into.push({ captured, replayed, ...place })
      return undefined
    }
  })
})

/** The second pass: the answers of the first pass's pairs, in the same walk order. */
export const answering = (answers: ReadonlyArray<OriginReading>): Ledger => {
  let next = 0
  return { at: () => ({ read: () => answers[next++] }) }
}
