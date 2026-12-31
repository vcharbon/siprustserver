/** The cases a session runs in the tests of its runs; it reads them from the workspace. */
import { defineBasicCase } from "@sip/basic-case"

const PARTIES = { caller: "sip:alice@atlanta.example.com", callee: "sip:bob@biloxi.example.com" }

/** A call answered, then ended by the caller. */
export const answered = defineBasicCase({ title: "answered", shape: "basic_call", ...PARTIES, final: [{ field: "status", eq: 200 }] })

/** The answered call, dialled to `user`. */
export const dialling = (user: string) =>
  defineBasicCase({ title: "answered", shape: "basic_call", ...PARTIES, callee: `sip:${user}@biloxi.example.com`, final: [{ field: "status", eq: 200 }] })

/** Three calls, each to a number of its own, that ring for `ringsMs` then stay up for `holdsMs`. */
export const three = (params: { readonly ringsMs: number; readonly holdsMs: number }) =>
  ["5550101", "5550102", "5550103"].map((number) =>
    defineBasicCase({ title: `to ${number}`, shape: "basic_call", ...PARTIES, callee: `sip:${number}@biloxi.example.com`, params, final: [{ field: "status", eq: 200 }] })
  )

/** A call the callee rejects with a 486. */
export const busy = defineBasicCase({ title: "busy", shape: "invite_reject", ...PARTIES, final: [{ field: "status", eq: 486 }] })

type Case = typeof busy
type Step = Extract<Case["document"]["flow"][number], { readonly leg: string }>

/** `one` under the id `id`, each message step as `edit` gives it. */
const edited = (one: Case, id: string, edit: (step: Step) => Step): Case => ({
  ...one,
  id,
  document: {
    ...one.document,
    case: { ...one.document.case, id, title: id },
    flow: one.document.flow.map((node) => ("leg" in node ? edit(node) : node))
  }
})

/** The rejected call, whose caller expects a 404. */
export const wrong = edited(busy, "wrong", (step) =>
  step.checks === undefined ? step : { ...step, checks: step.checks.map((check) => ({ ...check, value: "404" })) })

/** The answered call, held for `ms` before the caller ends it. */
export const held = (ms: number): Case =>
  edited(answered, "held", (step) =>
    step.op === "send" && step.msg?.method === "BYE" ? { ...step, delay: { ...step.delay!, ms, compressible: false } } : step)

/** The answered call, whose callee waits for an INFO the caller never sends, and whose BYE comes after it. */
export const silent: Case = {
  ...answered,
  id: "silent",
  document: {
    ...answered.document,
    case: { ...answered.document.case, id: "silent", title: "silent" },
    flow: answered.document.flow.flatMap((node) =>
      "leg" in node && node.op === "send" && node.msg?.method === "BYE"
        ? [
          { ...node, id: "info", leg: "B", op: "expect" as const, check: "assert" as const, msg: { method: "INFO" }, after: [] },
          { ...node, after: [...(node.after ?? []), "info"] }
        ]
        : [node]
    )
  }
}

export default [answered, busy]
