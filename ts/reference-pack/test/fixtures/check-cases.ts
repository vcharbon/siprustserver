/** Cases with a check in code, one for each way a check ends, in the order of their names; a session and a campaign read them with `session-cases.ts` beside them. */
import type { Checks } from "@sip/basic-case"
import { answered, wrong as misjudged } from "./session-cases.ts"

type Case = typeof answered

/** `one` as the case `id`, with the one call record it leaves. */
const named = (one: Case, id: string): Case => ({
  ...one,
  id,
  case: id,
  document: { ...one.document, case: { ...one.document.case, id, title: id } },
  claims: { "call-records": { count: 1 } }
})

export const checks: Checks = {
  sound: (call) => {
    const invite = call.messages.find(({ direction, method }) => method === "INVITE" && direction === "received")
    return [
      ...(call.legs.map(({ side }) => side).join() === "caller,called" ? [] : ["the legs are not a caller's and a called party's"]),
      ...(invite?.header("From")?.includes("alice@atlanta.example.com") ? [] : ["the called party does not see who calls"]),
      ...(call.ladder().includes("INVITE") ? [] : ["the ladder draws no INVITE"])
    ]
  },
  faulty: () => ["the caller hears no ring", "the called party is dialled twice"],
  thrown: () => {
    throw new Error("no third leg")
  },
  promised: (() => Promise.reject(new Error("too late"))) as unknown as Checks[string],
  wrong: () => []
}

export default [
  ...["faulty", "plain", "promised", "sound", "thrown"].map((id) => named(answered, id)),
  named(misjudged, "wrong")
]
