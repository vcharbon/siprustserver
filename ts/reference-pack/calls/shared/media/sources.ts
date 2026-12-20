/**
 * Sources and numberings under an unchanged session: the caller's SSRC changes, comes back, or
 * keeps its name while its timestamp or its sequence number leaps, no SIP telling of it. A
 * receiver takes a new SSRC as a new stream (RFC 3550 §8) and a leap under one SSRC as a defect of
 * whoever made it (§5.1), so a system that relays under an SSRC of its own owes its listener the
 * numbering it states. The called party talks throughout: the other way is never disturbed.
 */
import type { CompiledCell } from "@sip/rig"
import { type LegExpectations, MediaCall, numberOf, type System, type Talking } from "./kit.ts"

/** One answered call in which the caller says `talks` in order and the called party talks as long. */
const said = (
  system: System,
  n: number,
  title: string,
  note: string,
  talks: ReadonlyArray<Talking>,
  hears: LegExpectations = {}
): CompiledCell.CompiledCell => {
  const call = new MediaCall(system, numberOf(n))
  const { answered, acked } = call.connect()
  const caller = call.says("A", answered)
  talks.forEach((talk) => caller.talk(talk))
  const ms = talks.reduce((sum, talk) => sum + talk.ms + (talk.pauseMs ?? 0), 0)
  call.says("B", acked).talk({ ms })
  call.hangUp(acked, ms + 200)
  return call.cell({ title, note, B: hears })
}

const SECOND = 1000
const MINUTE = 60 * SECOND

export const sourceCases = (system: System): ReadonlyArray<CompiledCell.CompiledCell> => {
  const two = [{ ms: SECOND }, { ms: SECOND, source: "second" }]
  const leaping = (leap: NonNullable<Talking["leap"]>, marker?: boolean): ReadonlyArray<Talking> => [
    { ms: SECOND },
    { ms: SECOND, leap, ...(marker === undefined ? {} : { marker }) }
  ]
  const of = (n: number, title: string, note: string, talks: ReadonlyArray<Talking>, hears?: LegExpectations) =>
    said(system, n, title, note, talks, hears)
  return [
    of(1, "a new source in mid call", "the caller's SSRC changes, no SIP telling of it", two),
    of(2, "a new source in mid call, clean numbering", "the same, and what the called party hears never leaps under one SSRC", two, {
      cleanNumbering: true
    }),
    of(3, "back to the first source", "a second source, then the first again in its own numbering", [...two, { ms: SECOND, source: "first" }]),
    of(
      4,
      "five sources in a row",
      "a new SSRC every 400 ms",
      ["first", "second", "third", "fourth", "fifth"].map((source) => ({ ms: 400, source }))
    ),
    of(5, "the timestamp leaps a minute ahead, marked", "one SSRC, its first packet after the leap marked", leaping({ timestampMs: MINUTE }, true)),
    of(6, "the timestamp leaps a minute ahead, unmarked", "one SSRC, no packet marked", leaping({ timestampMs: MINUTE }, false)),
    of(7, "the timestamp leaps a minute back", "one SSRC, its first packet after the leap marked", leaping({ timestampMs: -MINUTE }, true)),
    of(8, "the sequence leaps", "one SSRC, its sequence number 20000 ahead", leaping({ sequence: 20_000 })),
    of(9, "a long silence", "one SSRC silent for 5 s, its timestamp following the time", [{ ms: SECOND }, { ms: SECOND, pauseMs: 5 * SECOND }]),
    of(10, "a silence the timestamp does not count", "one SSRC silent for 5 s, its timestamp going on as if it had not been", [
      { ms: SECOND },
      { ms: SECOND, pauseMs: 5 * SECOND, leap: { timestampMs: -5 * SECOND } }
    ])
  ]
}
