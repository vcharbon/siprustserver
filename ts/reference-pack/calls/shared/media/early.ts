/**
 * Media before the answer (RFC 3960): the called side talks on the description of its 183, under
 * none or either statement of the early-media authorization (RFC 5009), then answers and goes on
 * from another source or another port; and two forks of one INVITE, each a reliable early dialog
 * (RFC 3262) with a description and media of its own.
 */
import type { CompiledCell } from "@sip/rig"
import { CAPABILITIES } from "../call.ts"
import { MediaCall, numberOf, type System } from "./kit.ts"

const EARLY_MS = 1000
const TALK_MS = 1000

/** The called side's 183 carrying its answer, with `authorized` in its P-Early-Media where stated. */
const early = (call: MediaCall, from: string, authorized?: "sendrecv" | "inactive"): { sent: string; heard: string } => {
  const headers = authorized === undefined ? [] : [{ name: "P-Early-Media", value: authorized }]
  const sent = call.flow.send(
    "B",
    { status: 183, reason: "Session Progress", "cseq-method": "INVITE", headers, body: call.describe("B") },
    { from, ms: 20 }
  )
  const heard = call.flow.expect("A", { status: 183, "cseq-method": "INVITE", body: { mode: "sdp-present" } }, { from: sent })
  return { sent, heard }
}

/** An early announcement from the called side's own port, then its talk from a new source, from `socket` where stated. */
const announced = (
  system: System,
  n: number,
  title: string,
  note: string,
  how: { readonly authorized?: "sendrecv" | "inactive"; readonly socket?: string }
): CompiledCell.CompiledCell => {
  const call = new MediaCall(system, numberOf(n))
  const { sent } = early(call, call.dial(), how.authorized)
  const socket = how.socket === undefined ? {} : { socket: how.socket }
  const { answered, acked } = call.answer({ from: sent, ms: EARLY_MS + 100 }, socket)
  call.says("B", sent).talk({ ms: EARLY_MS, source: "announcement", ...(how.authorized === "inactive" ? { heard: "any" as const } : {}) })
    .at(acked).talk({ ms: TALK_MS, source: "party", ...socket })
  call.says("A", answered).talk({ ms: TALK_MS })
  call.hangUp(acked, TALK_MS + 200)
  return call.cell({ title, note, ...(how.socket === undefined ? {} : { B: { sockets: [how.socket] } }) })
}

/** The caller's INVITE offering reliable provisionals, on which two forks each state a port of their own and talk at once. */
const twoForks = (system: System, n: number): CompiledCell.CompiledCell => {
  const call = new MediaCall(system, numberOf(n))
  const { flow } = call
  const reliable = [...CAPABILITIES.filter(({ name }) => name !== "Supported"), { name: "Supported", value: "100rel" }]
  const callee = numberOf(n)
  const invite = flow.send("A", {
    method: "INVITE",
    ruri: { frozen: callee },
    from: { frozen: "sip:alice@atlanta.example.com" },
    to: { frozen: callee },
    headers: reliable,
    body: call.describe("A")
  })
  flow.expect("A", { status: 100, reason: "Trying", "cseq-method": "INVITE", cseq: 1 }, { from: invite, auto: true })
  const reached = flow.expect("B", { method: "INVITE", body: { mode: "sdp-present" } }, { from: invite })
  const fork = (tag: string, relayed: string, from: string, ms: number, socket?: string): string => {
    const sent = flow.send("B", {
      status: 183,
      reason: "Session Progress",
      "cseq-method": "INVITE",
      headers: [{ name: "Require", value: "100rel" }, { name: "RSeq", value: "1" }],
      body: call.describe("B", socket === undefined ? {} : { socket })
    }, { from, ms, early: tag })
    const heard = flow.expect("A", { status: 183, "cseq-method": "INVITE", body: { mode: "sdp-present" } }, { from: sent, early: relayed })
    const prack = flow.send("A", { method: "PRACK" }, { from: heard, early: relayed })
    const pracked = flow.expect("B", { method: "PRACK" }, { from: prack, early: tag })
    const ok = flow.send("B", { status: 200, reason: "OK", "cseq-method": "PRACK" }, { from: pracked, early: tag })
    flow.expect("A", { status: 200, "cseq-method": "PRACK" }, { from: ok, early: relayed })
    return ok
  }
  const first = fork("f1", "r1", reached, 20)
  const second = fork("f2", "r2", first, 100, "second fork")
  const ok = flow.send("B", { status: 200, reason: "OK", "cseq-method": "INVITE", headers: [...CAPABILITIES] }, {
    from: second,
    ms: EARLY_MS,
    early: "f1"
  })
  const answered = flow.expect("A", { status: 200, "cseq-method": "INVITE" }, { from: ok, early: "r1" })
  const ack = flow.send("A", { method: "ACK", cseq: 1 }, { from: answered, auto: true })
  const acked = flow.expect("B", { method: "ACK", cseq: 1 }, { from: ack, auto: true, early: "f1" })
  call.says("B", first).talk({ ms: EARLY_MS, source: "first fork", heard: "any" }).at(acked).talk({ ms: TALK_MS, source: "first fork" })
  call.saysBeside("B", second).talk({ ms: EARLY_MS - 100, source: "second fork", socket: "second fork", heard: "any" })
  call.says("A", answered).talk({ ms: TALK_MS })
  call.hangUp(acked, TALK_MS + 200)
  return call.cell({
    title: "two reliable early dialogs talking at once",
    note: "two forks, each a reliable 183 with its own description and its own media; the first answers and is heard",
    B: { sockets: ["second fork"] }
  })
}

export const earlyCases = (system: System): ReadonlyArray<CompiledCell.CompiledCell> => [
  announced(system, 60, "early media", "an announcement on the 183, then the party under another source", {}),
  announced(system, 61, "early media authorized", "the 183 states P-Early-Media: sendrecv", { authorized: "sendrecv" }),
  announced(system, 62, "early media not authorized", "the 183 states P-Early-Media: inactive, so the announcement may be kept out: shown, not judged", {
    authorized: "inactive"
  }),
  announced(system, 63, "early media, the party on another port", "the 200 states another port than the 183 did", { socket: "party" }),
  twoForks(system, 64)
]
