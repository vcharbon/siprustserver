/** A cell's media summed up on its `media` line, read tolerantly. */
import { describe, expect, it } from "vitest"
import { mediaSummaryOf, readMediaSummary } from "../src/media-summary.js"

const STATED = { worst_start_ms: 40, worst_lost_ms: 260, band: "degraded", streams: 2, unheard: 0 }

const media = (detail: unknown, name = "media") => ({ name, detail })

describe("a media line's summary", () => {
  it("reads every field the Rust detail writes", () => {
    expect(mediaSummaryOf([media({ failures: [0], media: STATED })])).toEqual({
      worstStartMs: 40,
      worstLostMs: 260,
      band: "degraded",
      streams: 2,
      unheard: 0
    })
  })

  it("is none where the line states none, as a run stored before it does", () => {
    expect(mediaSummaryOf([])).toBeUndefined()
    expect(mediaSummaryOf([media(null), media(undefined), media({ failures: [0] })])).toBeUndefined()
    expect(mediaSummaryOf([{ name: "media" }])).toBeUndefined()
  })

  it("is none where a field is absent", () => {
    for (const field of Object.keys(STATED)) {
      const partial: Record<string, unknown> = { ...STATED }
      delete partial[field]
      expect(readMediaSummary({ media: partial }), field).toBeUndefined()
    }
  })

  it("is none where a value is of another kind, and never throws", () => {
    const malformed: readonly unknown[] = [
      { ...STATED, band: "fine" },
      { ...STATED, band: 2 },
      { ...STATED, streams: "2" },
      { ...STATED, worst_start_ms: -1 },
      { ...STATED, worst_lost_ms: 1.5 },
      { ...STATED, unheard: Number.NaN },
      [STATED],
      "media",
      7
    ]
    for (const one of malformed) expect(readMediaSummary({ media: one }), JSON.stringify(one)).toBeUndefined()
    expect(readMediaSummary("media")).toBeUndefined()
    expect(readMediaSummary([{ media: STATED }])).toBeUndefined()
  })

  it("is failing where its line fails, whatever band the detail states, and the figures' band where it passes", () => {
    const normal = { ...STATED, band: "normal" }
    const answered = (summed: unknown, answer: string) => ({ ...media({ media: summed }), answer })
    expect(mediaSummaryOf([answered(normal, "fail")])?.band).toBe("failing")
    expect(mediaSummaryOf([answered(normal, "pass")])?.band).toBe("normal")
    expect(mediaSummaryOf([answered(STATED, "pass")])?.band).toBe("degraded")
  })

  it("is read off the line named media alone, the first that reads", () => {
    expect(mediaSummaryOf([media({ media: STATED }, "relay")])).toBeUndefined()
    const failing = { ...STATED, band: "failing" }
    expect(mediaSummaryOf([media({ media: "x" }), media({ media: failing }), media({ media: STATED })])?.band).toBe(
      "failing"
    )
  })
})
