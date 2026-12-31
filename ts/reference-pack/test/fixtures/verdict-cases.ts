/** Cases that do not pass, each for a reason of its own; a session reads them with `session-cases.ts` beside them. */
import { answered } from "./session-cases.ts"

type Case = typeof answered
type Node = Case["document"]["flow"][number]

/** The answered call under the id `id`, each node of its flow as `edit` gives it. */
const edited = (id: string, edit: (node: Node) => ReadonlyArray<Node>): Case => ({
  ...answered,
  id,
  document: { ...answered.document, case: { ...answered.document.case, id, title: id }, flow: answered.document.flow.flatMap(edit) }
})

/** The answered call with two claims that no part of the simulated lane answers, one of no collector at all. */
export const claimed: Case = { ...answered, id: "claimed", claims: { nothing: 1, "sut-log": {} } }

/** A case the interpreter refuses: its fourth step states a method and a status. */
export const refused = edited("refused", (node) => ("leg" in node && node.id === "s4" ? [{ ...node, msg: { ...node.msg, method: "INFO" } }] : [node]))

/** The answered call, its INVITE sent with no hop left. */
export const hopless = edited("hopless", (node) =>
  "leg" in node && node.op === "send" && node.msg?.method === "INVITE"
    ? [{ ...node, msg: { ...node.msg, headers: [{ name: "Max-Forwards", value: "0" }] } }]
    : [node])

/** The answered call, which nobody ends. */
export const unended = edited("unended", (node) =>
  "leg" in node && (node.msg?.method === "BYE" || node.msg?.["cseq-method"] === "BYE") ? [] : [node])
