/**
 * The origin reading: an origin the replayed endpoint mints is read as the
 * captured one only where both sides minted it, the pairing of origin
 * identities holds one-to-one across the cell, a session opens in the same
 * form on both sides, and each session steps its version alike, each side in
 * its own order. A relayed origin, a session continued under another sess-id and
 * a version step of another size stay differences.
 */
import { describe, expect, it } from "vitest"
import {
  breakMended,
  type Driven,
  identitiesIn,
  identityOf,
  notContinued,
  originOf,
  parseOrigin,
  readings,
  readOrigins,
  versionStepOne
} from "../src/sdporigin.js"

const sdp = (origin: string, port = 6000): string =>
  `v=0\r\n${origin}\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio ${port} RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n`
const o = (id: number | string, version: number | string, user = "-", address = "192.0.2.10"): string =>
  `o=${user} ${id} ${version} IN IP4 ${address}`

const PEER = o(555, 555, "peer", "198.51.100.7")
const nothingDriven = { captured: new Set<string>(), replayed: new Set<string>() }
const peerDriven = {
  captured: identitiesIn([sdp(PEER)]),
  replayed: identitiesIn([sdp(PEER)])
}

describe("parseOrigin", () => {
  it("reads six fields with numeric sess-id and sess-version", () => {
    expect(parseOrigin(o(100, 101))).toEqual({
      username: "-",
      sessId: 100n,
      sessVersion: 101n,
      network: "IN IP4 192.0.2.10"
    })
    expect(parseOrigin("o=- 18446744073709551615 1 IN IP4 h")?.sessId).toBe(18446744073709551615n)
    expect(parseOrigin("o=- abc 1 IN IP4 h")).toBeUndefined()
    expect(parseOrigin("o=- 1 1 IN IP4")).toBeUndefined()
  })

  it("an origin is the first `o=` line of a text; the identity leaves the version out", () => {
    const origin = originOf(sdp(o(7, 9)))!
    expect(identityOf(origin)).toBe("- 7 IN IP4 192.0.2.10")
    expect(originOf("v=0\r\ns=-\r\n")).toBeUndefined()
  })
})

/** The pairs in one order shared by both sides, each answered. */
const read = (pairs: ReadonlyArray<readonly [string, string]>, driven: Driven = nothingDriven) =>
  readOrigins(pairs.map(([captured, replayed], at) => ({ captured, replayed, capturedAt: at, replayedAt: at, leg: 0 })), driven)

describe("readOrigins", () => {
  const S = (id: number, version: number, user = "-", address = "192.0.2.10") => sdp(o(id, version, user, address))

  it("admits an opened session and its +1 continuation, numbers apart", () => {
    expect(read([[S(1000, 1000), S(7, 7)], [S(1000, 1001), S(7, 8)]])).toEqual([true, true])
  })

  it("the same session continued under another sess-id at the right +1 step is refused", () => {
    expect(read([[S(1000, 1000), S(7, 7)], [S(1000, 1001), S(9, 8)]])).toEqual([true, false])
  })

  it("a new captured session the replay continues under its old sess-id is refused", () => {
    expect(read([[S(1000, 1000), S(7, 7)], [S(2000, 2000), S(7, 8)]])).toEqual([true, false])
  })

  it("a version step of another size is refused", () => {
    expect(read([[S(1000, 1000), S(7, 7)], [S(1000, 1001), S(7, 9)]])).toEqual([true, false])
    expect(read([[S(1000, 1000), S(7, 7)], [S(1000, 1001), S(7, 7)]])).toEqual([true, false])
  })

  it("an unchanged version on both sides is the same step", () => {
    expect(read([[S(1000, 1000), S(7, 7)], [S(1000, 1000), S(7, 7)]])).toEqual([true, true])
  })

  it("a pair recorded as equal still binds the pairing", () => {
    expect(read([[S(1000, 1000), S(1000, 1000)], [S(1000, 1001), S(7, 1001)]])).toEqual([true, false])
  })

  it("a relayed peer origin with shifted numbers is refused on either side", () => {
    expect(read([[sdp(PEER), sdp(o(556, 556, "peer", "198.51.100.7"))]], peerDriven)).toEqual([false])
    // The capture minted it; the replay relayed a peer's.
    expect(read([[S(1000, 1000), sdp(PEER)]], peerDriven)).toEqual([false])
    // The capture relayed a peer's; the replay minted one.
    expect(read([[sdp(PEER), S(7, 7)]], peerDriven)).toEqual([false])
  })

  it("a username or network that differs is no numbers-only difference", () => {
    expect(read([[S(1000, 1000), S(7, 7, "other")]])).toEqual([false])
    expect(read([[S(1000, 1000), S(7, 7, "-", "192.0.2.11")]])).toEqual([false])
  })

  it("a description with no readable origin is no pair and binds nothing", () => {
    expect(read([["v=0\r\n", S(7, 7)], [S(1000, 1000), S(7, 7)]])).toEqual([false, true])
  })

  it("two captured sessions the replay folds into one are refused, whatever the step", () => {
    expect(read([[S(1000, 1000), S(7, 7)], [S(2000, 2000), S(7, 8)]])).toEqual([true, false])
  })

  it("one captured session the replay splits into two is refused", () => {
    expect(read([[S(1000, 1000), S(7, 7)], [S(1000, 1001), S(8, 8)]])).toEqual([true, false])
  })

  it("a pairing broken on the third description is refused although its step matches", () => {
    expect(read([[S(100, 100), S(7, 7)], [S(200, 200), S(9, 9)], [S(100, 101), S(9, 10)]])).toEqual([true, true, false])
  })

  it("a session opened in another form is refused: sess-version equal to sess-id on one side only", () => {
    expect(read([[S(1000, 1000), S(7, 1)]])).toEqual([false])
    expect(read([[S(1000, 1), S(7, 7)]])).toEqual([false])
    expect(read([[S(1000, 1), S(7, 1)]])).toEqual([true])
  })

  it("pairs by origin identity: one sess-id under another username or address is another session", () => {
    // Same captured sess-id, two identities; the replay mints two sessions.
    expect(read([[S(1000, 1000), S(7, 7)], [S(1000, 1000, "other"), S(8, 8, "other")]])).toEqual([true, true])
    expect(read([[S(1000, 1000), S(7, 7)], [S(1000, 1000, "-", "192.0.2.11"), S(8, 8, "-", "192.0.2.11")]]))
      .toEqual([true, true])
    // Same replayed sess-id, two identities, against two captured sessions.
    expect(read([[S(1000, 1000), S(7, 7)], [S(2000, 2000, "other"), S(7, 7, "other")]])).toEqual([true, true])
  })

  it("steps each side in its own order: a replay that reaches two legs in the other order still steps alike", () => {
    // The capture sends +1 to one leg (flow position 0) then +2 to the other
    // (1); the replay's wire has the second leg first, with +1 there.
    const got = readOrigins([
      { captured: S(1000, 1000), replayed: S(7, 7), capturedAt: 0, replayedAt: 0, leg: 0 },
      { captured: S(1000, 1001), replayed: S(7, 9), capturedAt: 1, replayedAt: 2, leg: 1 },
      { captured: S(1000, 1002), replayed: S(7, 8), capturedAt: 2, replayedAt: 1, leg: 2 }
    ], nothingDriven)
    expect(got).toEqual([true, true, true])
  })
})

describe("notContinued", () => {
  const S = (id: number, version: number, user = "-", address = "192.0.2.10") => sdp(o(id, version, user, address))
  /** The pairs on legs `legs` (leg 0 by default), one order shared by both sides. */
  const read = (pairs: ReadonlyArray<readonly [string, string]>, legs: ReadonlyArray<number> = []) =>
    notContinued(
      pairs.map(([captured, replayed], at) => ({ captured, replayed, capturedAt: at, replayedAt: at, leg: legs[at] ?? 0 }))
    )

  it("marks a description the capture continues on its leg where the replay opens another session", () => {
    expect(read([[S(1000, 1000), S(7, 7)], [S(1000, 1001), S(9, 9)]])).toEqual([false, true])
    expect(read([[S(1000, 1000), S(7, 7)], [S(1000, 1001), S(9, 9, "-", "192.0.2.99")]])).toEqual([false, true])
  })

  it("marks a version the replay jumps, resets, or keeps over a changed description", () => {
    expect(read([[S(1000, 1000), S(7, 7)], [S(1000, 1001), S(7, 9)]])).toEqual([false, true])
    expect(read([[S(1000, 1000), S(7, 7)], [S(1000, 1001), S(7, 6)]])).toEqual([false, true])
    const moved = sdp(o(7, 7), 6002)
    expect(read([[S(1000, 1000), S(7, 7)], [S(1000, 1001), moved]])).toEqual([false, true])
  })

  it("marks nothing the replay does as RFC 3264 §8 allows, whatever step the capture took", () => {
    expect(read([[S(1000, 1000), S(7, 7)], [S(1000, 1001), S(7, 8)]])).toEqual([false, false])
    expect(read([[S(1000, 1000), S(7, 7)], [S(1000, 1000), S(7, 7)]])).toEqual([false, false])
    // An unchanged description keeps its version: no break, though the capture stepped.
    expect(read([[S(1000, 1000), S(7, 7)], [S(1000, 1001), S(7, 7)]])).toEqual([false, false])
    // A +1 on an unchanged description is allowed too.
    expect(read([[S(1000, 1000), S(7, 7)], [S(1000, 1000), S(7, 8)]])).toEqual([false, false])
  })

  it("marks nothing where the capture itself opens another session on the leg", () => {
    expect(read([[S(1000, 1000), S(7, 7)], [S(2000, 2000), S(9, 9)]])).toEqual([false, false])
  })

  it("reads each leg on its own: a session the replay opens afresh on another leg is no break", () => {
    expect(read([[S(1000, 1000), S(7, 7)], [S(1000, 1001), S(9, 9)]], [0, 1])).toEqual([false, false])
  })

  it("a description with no readable origin breaks nothing and continues nothing", () => {
    expect(read([["v=0\r\n", S(7, 7)], [S(1000, 1001), S(9, 9)]])).toEqual([false, false])
  })
})

describe("versionStepOne", () => {
  // A peer's session the endpoint relays: identity kept, the numbers its own.
  const P = (version: number, id = 555, user = "peer", address = "198.51.100.7") => sdp(o(id, version, user, address))
  /** The pairs on legs `legs` (leg 0 by default), one order shared by both sides. */
  const sightings = (pairs: ReadonlyArray<readonly [string, string]>, legs: ReadonlyArray<number> = []) =>
    pairs.map(([captured, replayed], at) => ({ captured, replayed, capturedAt: at, replayedAt: at, leg: legs[at] ?? 0 }))
  const read = (pairs: ReadonlyArray<readonly [string, string]>, legs: ReadonlyArray<number> = []) =>
    versionStepOne(sightings(pairs, legs))

  it("reads a sess-version ours steps by one where the capture's is above it", () => {
    expect(read([[P(100), P(100)], [P(102), P(101)]])).toEqual([false, true])
  })

  it("reads every later description of the session the same distance below the capture's", () => {
    expect(read([[P(100), P(100)], [P(102), P(101)], [P(103), P(102)], [P(104), P(103)]])).toEqual([false, true, true, true])
  })

  it("reads an unchanged description ours repeats at the version it holds, the capture's above it", () => {
    expect(readings(sightings([[P(100), P(100)], [P(102), P(101)], [P(102), P(101)]]), peerDriven))
      .toEqual([undefined, "version-step-one", "version-step-one"])
  })

  it("reads nothing where ours steps by more than one, or stands above the capture's", () => {
    expect(read([[P(100), P(100)], [P(104), P(102)]])).toEqual([false, false])
    expect(read([[P(100), P(101)], [P(101), P(102)]])).toEqual([false, false])
    expect(read([[P(100), P(100)], [P(101), P(101)]])).toEqual([false, false])
  })

  it("reads nothing on the description opening the session on the leg, nor across legs", () => {
    expect(read([[P(102), P(101)]])).toEqual([false])
    expect(read([[P(100), P(100)], [P(102), P(101)]], [0, 1])).toEqual([false, false])
    // Another session on the leg before: no previous description of this one.
    expect(read([[P(100, 777), P(100, 777)], [P(102), P(101)]])).toEqual([false, false])
  })

  it("reads nothing where another field of the origin differs too", () => {
    expect(read([[P(100), P(100)], [P(102, 556), P(101)]])).toEqual([false, false])
    expect(read([[P(100), P(100)], [P(102, 555, "other"), P(101)]])).toEqual([false, false])
    expect(read([[P(100), P(100)], [P(102, 555, "peer", "198.51.100.8"), P(101)]])).toEqual([false, false])
  })

  it("is the reading `version-step-one`, after a minted origin and a session not continued", () => {
    expect(readings(sightings([[P(100), P(100)], [P(102), P(101)]]), peerDriven)).toEqual([undefined, "version-step-one"])
    expect(readings(sightings([[P(100), P(100)], [P(101), P(103)]]), peerDriven)).toEqual([undefined, "not-continued"])
  })
})

describe("breakMended", () => {
  /** A peer's session the endpoint relays; `port` stands for the rest of the description. */
  const P = (version: number, port = 6000, user = "peer", address = "198.51.100.7") =>
    sdp(o(555, version, user, address), port)
  /** The pairs on legs `legs` (leg 0 by default), one order shared by both sides. */
  const sightings = (pairs: ReadonlyArray<readonly [string, string]>, legs: ReadonlyArray<number> = []) =>
    pairs.map(([captured, replayed], at) => ({ captured, replayed, capturedAt: at, replayedAt: at, leg: legs[at] ?? 0 }))
  const read = (pairs: ReadonlyArray<readonly [string, string]>, legs: ReadonlyArray<number> = []) =>
    breakMended(sightings(pairs, legs))

  it("reads an address the capture changes under its sess-id where the replay keeps the held one", () => {
    expect(read([[P(100), P(100)], [P(100, 6000, "peer", "198.51.100.99"), P(100)]])).toEqual([false, true])
  })

  it("reads an address the capture changes over a changed description where the replay steps the held one by one", () => {
    expect(read([[P(100), P(100)], [P(100, 6002, "peer", "198.51.100.99"), P(101, 6002)]])).toEqual([false, true])
  })

  it("reads a username and an address the capture changes together", () => {
    expect(read([[P(100), P(100)], [P(100, 6000, "other", "198.51.100.99"), P(100)]])).toEqual([false, true])
  })

  it("reads a version the capture keeps over a changed description, mended at +1, and every later description ahead", () => {
    expect(read([[P(100), P(100)], [P(100, 6002), P(101, 6002)], [P(101, 6004), P(102, 6004)], [P(101, 6004), P(102, 6004)]]))
      .toEqual([false, true, true, true])
  })

  it("reads a version the capture lowers after its own +1 over an unchanged description, relayed as written, where the replay repeats the held one", () => {
    expect(read([[P(100), P(100)], [P(101), P(101)], [P(100), P(101)]])).toEqual([false, false, true])
  })

  it("reads nothing from a replayed +1 over an unchanged description the capture kept at its version, nor after it", () => {
    expect(read([[P(100), P(100)], [P(100, 6002), P(101, 6002)], [P(100, 6002), P(102, 6002)], [P(101, 6004), P(103, 6004)]]))
      .toEqual([false, true, false, false])
  })

  it("reads nothing from a replayed +1 over an unchanged description after the break, though the capture steps by one there", () => {
    expect(read([[P(100), P(100)], [P(100, 6002), P(101, 6002)], [P(101, 6002), P(102, 6002)]])).toEqual([false, true, false])
  })

  it("reads nothing from a replayed +1 over an unchanged description whose captured counterpart sits elsewhere in the capture's order", () => {
    const got = breakMended([
      { captured: P(100), replayed: P(100), capturedAt: 0, replayedAt: 0, leg: 0 },
      { captured: P(100, 6002), replayed: P(101, 6002), capturedAt: 1, replayedAt: 1, leg: 0 },
      { captured: P(101, 6004), replayed: P(103, 6004), capturedAt: 2, replayedAt: 3, leg: 0 },
      { captured: P(102, 6004), replayed: P(102, 6004), capturedAt: 3, replayedAt: 2, leg: 0 }
    ])
    expect(got[2]).toBe(false)
  })

  it("starts the leg anew at a dialog-opening INVITE: a later dialog's session is no break of the earlier one's", () => {
    const got = breakMended([
      { captured: P(100), replayed: P(100), capturedAt: 0, replayedAt: 0, leg: 0, opens: true },
      { captured: P(100, 6002, "peer", "198.51.100.99"), replayed: P(101, 6002), capturedAt: 1, replayedAt: 1, leg: 0 },
      { captured: sdp(o(777, 777, "peer", "198.51.100.8"), 6004), replayed: P(102, 6004), capturedAt: 2, replayedAt: 2, leg: 0, opens: true },
      { captured: sdp(o(777, 778, "peer", "198.51.100.8"), 6006), replayed: P(103, 6006), capturedAt: 3, replayedAt: 3, leg: 0 }
    ])
    expect(got).toEqual([false, true, false, false])
  })

  it("reads a break within the later dialog after a dialog-opening INVITE", () => {
    const got = breakMended([
      { captured: P(100), replayed: P(100), capturedAt: 0, replayedAt: 0, leg: 0, opens: true },
      { captured: P(100, 6002), replayed: P(102, 6002), capturedAt: 1, replayedAt: 1, leg: 0 },
      { captured: P(200), replayed: P(200), capturedAt: 2, replayedAt: 2, leg: 0, opens: true },
      { captured: P(200, 6002), replayed: P(201, 6002), capturedAt: 3, replayedAt: 3, leg: 0 }
    ])
    expect(got).toEqual([false, false, false, true])
  })

  it("reads nothing where the replay breaks its own session too", () => {
    expect(read([[P(100), P(100)], [P(100, 6002), P(102, 6002)]])).toEqual([false, false])
    expect(read([[P(100), P(100)], [P(100, 6002), P(100, 6002)]])).toEqual([false, false])
    expect(read([[P(100), P(100)], [P(100, 6000, "peer", "198.51.100.99"), P(100, 6000, "peer", "198.51.100.98")]]))
      .toEqual([false, false])
  })

  it("reads nothing where the capture keeps its session and the replay differs", () => {
    const S = (id: number, version: number, port = 6000) => sdp(o(id, version), port)
    expect(read([[S(1000, 1000), S(7, 7)], [S(1000, 1001, 6002), S(7, 8, 6002)]])).toEqual([false, false])
  })

  it("reads nothing without a predecessor on the leg, or with one that does not parse", () => {
    expect(read([[P(100, 6000, "peer", "198.51.100.99"), P(100)]])).toEqual([false])
    expect(read([[P(100), P(100)], [P(100, 6000, "peer", "198.51.100.99"), P(100)]], [0, 1])).toEqual([false, false])
    expect(read([["v=0\r\n", P(100)], [P(100, 6000, "peer", "198.51.100.99"), P(100)]])).toEqual([false, false])
    expect(read([[P(100), "v=0\r\n"], [P(100, 6000, "peer", "198.51.100.99"), P(100)]])).toEqual([false, false])
  })

  it("reads nothing at a captured origin that does not parse after the break, nor at the next one", () => {
    expect(read([
      [P(100), P(100)],
      [P(100, 6002), P(101, 6002)],
      [sdp("o=peer 555 x IN IP4 198.51.100.7", 6004), P(102, 6004)],
      [P(101, 6006), P(103, 6006)]
    ])).toEqual([false, true, false, false])
  })

  it("reads nothing on a leg whose steps name early dialogs", () => {
    const forked = sightings([[P(100), P(100)], [P(100, 6000, "peer", "198.51.100.99"), P(100)]])
      .map((s, at) => ({ ...s, early: `e${at}` }))
    expect(breakMended(forked)).toEqual([false, false])
  })

  it("reads each side in its own order: the capture breaks on its second description, which the replay receives first", () => {
    const got = breakMended([
      { captured: P(100), replayed: P(100), capturedAt: 0, replayedAt: 0, leg: 0 },
      { captured: P(100, 6002), replayed: P(101, 6002), capturedAt: 2, replayedAt: 1, leg: 0 },
      { captured: P(101, 6004), replayed: P(102, 6004), capturedAt: 1, replayedAt: 2, leg: 0 }
    ])
    expect(got).toEqual([false, true, false])
  })

  it("is the reading `break-mended`, after the other readings", () => {
    expect(readings(sightings([[P(100), P(100)], [P(100, 6002), P(101, 6002)]]), peerDriven))
      .toEqual([undefined, "break-mended"])
  })
})
