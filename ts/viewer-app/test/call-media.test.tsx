/**
 * A captured call's media under its ladder: the chip per stream, its findings
 * one line each, its figures as the document states them, and `none` where a
 * call or a stream has nothing.
 */
import { buildFlowsLayout, parseFlowsDocument } from "@sip/viewer-core"
import { renderToStaticMarkup } from "react-dom/server"
import { describe, expect, it } from "vitest"
import { mediaGroups, startText } from "../src/call-media.ts"
import { CallMedia, StreamFigures } from "../src/components/CallMedia.tsx"

const SIP_A = "192.0.2.10:5060"
const SIP_B = "198.51.100.20:5060"

const party = (tag: string | null) => ({ uri: "sip:5551234@example.invalid", tag })

const msg = (atUs: number, src: string, dst: string, summary: Record<string, unknown>) => ({
  ts_us: 1_000_000 + atUs,
  src,
  dst,
  hop: 0,
  retx: false,
  raw: "",
  summary: { from: party("a1"), to: party(null), ...summary }
})

const stream = (ssrc: number, fitness: string, fields: Record<string, unknown> = {}) => ({
  leg: 0,
  hop: 0,
  author: "caller",
  announced_by: "both",
  src: "198.51.100.20:50000",
  dst: "192.0.2.10:40000",
  ssrc,
  packets: 50,
  first_us: 120_000,
  last_us: 1_120_000,
  payload_types: [{ pt: 8, packets: 50, first_us: 120_000, last_us: 1_120_000 }],
  sequence: { lost: 0, reordered: 0 },
  screening: { fitness, pass_through: "applied" },
  ...fields
})

const document = {
  schema: 5,
  legs: [
    {
      call_id: "c-1@example.invalid",
      msgs: [
        msg(0, SIP_A, SIP_B, { kind: "request", method: "INVITE", uri: "sip:5551234@example.invalid", cseq: { seq: 1, method: "INVITE" } }),
        msg(100_000, SIP_B, SIP_A, { kind: "response", status: 200, reason: "OK", cseq: { seq: 1, method: "INVITE" } })
      ]
    },
    {
      call_id: "c-2@example.invalid",
      msgs: [msg(2_000_000, SIP_A, SIP_B, { kind: "request", method: "INVITE", uri: "sip:1555@example.invalid", cseq: { seq: 1, method: "INVITE" } })]
    },
    {
      call_id: "c-3@example.invalid",
      msgs: [msg(3_000_000, SIP_A, SIP_B, { kind: "request", method: "INVITE", uri: "sip:1555@example.invalid", cseq: { seq: 1, method: "INVITE" } })]
    }
  ],
  groups: [
    {
      legs: [0],
      t0_us: 1_000_000,
      media: {
        streams: [
          stream(0x10, "fit", { after_answer_us: 20_000 }),
          stream(0x20, "fit_with_notes", {
            after_answer_us: -30_000,
            telephone_events: [{ timestamp: 8000, at_us: 500_000, packets: 6 }],
            gaps: [{ at_us: 900_000, silent_ms: 250 }],
            screening: { fitness: "fit_with_notes", pass_through: "applied", kinds: { "media-marker/missing": 2 } }
          }),
          stream(0x30, "unfit", {
            sequence: { lost: 7, reordered: 0 },
            screening: { fitness: "unfit", pass_through: "no_pair", kinds: { "media-address/unstated": 12 } }
          }),
          stream(0x40, "fit", { packets: 0, payload_types: [] })
        ],
        screening: { signalled: "read", fit: 2, fit_with_notes: 1, unfit: 1, elsewhere: { "media-rtcp/sender-silent": 1 } }
      }
    },
    { legs: [1], t0_us: 3_000_000 },
    { legs: [2], t0_us: 4_000_000, media: { screening: { signalled: "none", fit: 0, fit_with_notes: 0, unfit: 0 } } }
  ]
}

const read = parseFlowsDocument(document)
if (!read.ok) throw new Error(read.reason)
const layout = buildFlowsLayout(read.document)

const markup = renderToStaticMarkup(
  <CallMedia document={read.document} groups={[0, 1, 2]} placements={layout.media.placements} selected="capture:g0:s1" />
)

describe("a call's media", () => {
  it("chips each stream's fitness with the tone of its verdict, the worst on the call's head", () => {
    expect(markup).toContain(`<span class="tag media-fitness matched">fit</span>`)
    expect(markup).toContain(`<span class="tag media-fitness extra">fit with notes</span>`)
    expect(markup).toContain(`<span class="tag media-fitness missing">unfit</span>`)
    expect(markup).toMatch(/media · call group 0 <span class="count">4<\/span> <span class="tag media-fitness missing">unfit<\/span>/)
  })

  it("lists a stream's findings one line each, rule and count, the full text on demand", () => {
    expect(markup).toContain(`<code class="verdict-tag finding-rule">media-address</code>`)
    expect(markup).toContain("unstated · ×12")
    expect(markup).toContain(
      "media-address/unstated: 12 occurrences on 198.51.100.20:50000 → 192.0.2.10:40000, SSRC 0x00000030, leg 0 hop 0"
    )
    expect(markup).toContain("sender-silent · ×1")
  })

  it("states who sends to whom by the dialog's ends", () => {
    expect(markup).toContain("<td>callee → caller</td>")
  })

  it("states the start against the answer and the loss as the document gives them, untoned", () => {
    expect(markup).toContain("+20.0 ms after answer")
    expect(markup).toContain("30.0 ms before answer")
    expect(markup).toContain("<td>7 pkt</td>")
    expect(markup).toContain("1 · longest 250 ms")
    expect(startText({ ...read.document.groups[0]!.media!.streams[0]!, afterAnswerUs: undefined })).toBe("—")
    expect(
      startText({
        ...read.document.groups[0]!.media!.streams[0]!,
        afterAnswerUs: undefined,
        screening: { ...read.document.groups[0]!.media!.streams[0]!.screening, startUnseen: true }
      })
    ).toBe("start unseen")
  })

  it("reads a call with no media section, a call with no stream and a stream with no packet as none", () => {
    expect(markup).toMatch(/media · call group 1 <span class="count">0<\/span><\/h4><p class="muted">none<\/p>/)
    expect(markup).toContain(`<p class="muted">streams none</p>`)
    expect(markup).toMatch(/<td>none<\/td><td>none<\/td><td>0 pkt<\/td>/)
  })

  it("opens the picked stream's figures, its RFC 4733 event without a digit", () => {
    expect(markup).toContain("<dt>RFC 4733 event +500.0 ms</dt><dd>6 pkt · RTP ts 8000</dd>")
    const figures = renderToStaticMarkup(<StreamFigures stream={read.document.groups[0]!.media!.streams[2]!} />)
    expect(figures).toContain("<dt>pass-through</dt><dd>no pair</dd>")
    expect(figures).toContain("<dt>lost · reordered</dt><dd>7 · 0</dd>")
  })

  it("lists the case's calls first, then every other call with media on screen, so a drawn stream opens", () => {
    const groups = mediaGroups([1], read.document, layout)
    expect(groups).toEqual([1, 0, 2])
    const listed = renderToStaticMarkup(
      <CallMedia document={read.document} groups={groups} placements={layout.media.placements} selected="capture:g0:s1" />
    )
    expect(listed).toContain("<dt>RFC 4733 event +500.0 ms</dt>")
    expect(mediaGroups([1], read.document, buildFlowsLayout(read.document, { legs: [1] }))).toEqual([1])
  })

  it("lists nothing where the ladder is about no call", () => {
    expect(renderToStaticMarkup(<CallMedia document={read.document} groups={[]} placements={[]} />))
      .toContain(`<p class="muted">media none</p>`)
  })

  it("names no colour of its own", () => {
    expect(markup).not.toMatch(/#[0-9a-fA-F]{3,8}\b|rgba?\(|hsl\(|style=/)
  })
})
