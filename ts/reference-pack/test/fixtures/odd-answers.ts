/** Cases whose checks answer or throw what no line can hold as it is, beside one that finds nothing. */
import { type Checks, defineBasicCase } from "@sip/basic-case"

const call = (title: string) =>
  defineBasicCase({
    title,
    shape: "basic_call",
    caller: "sip:alice@atlanta.example.com",
    callee: "sip:bob@biloxi.example.com",
    final: [{ field: "status", eq: 200 }],
    claims: { "call-records": { count: 1 } }
  })

export default ["bare", "bytes", "fine", "gaps"].map(call)

export const checks: Checks = {
  bare: () => {
    throw Object.create(null)
  },
  bytes: () => ["the body is a\u0000b\nand \ud83d alone"],
  fine: () => [],
  gaps: ({ messages }) => {
    const wrong: Array<string> = []
    messages.forEach(({ status }, at) => {
      if (status === 180) wrong[at] = "a 180"
    })
    return wrong
  }
}
