/** Alice calls Bob, who rings and answers; a check in code fails the case when the 180 takes over 500 ms to reach her. */
import { type Checks, defineBasicCase } from "@sip/basic-case"

export default [
  defineBasicCase({
    title: "ring in time",
    shape: "basic_call",
    caller: "sip:alice@atlanta.example.com",
    callee: "sip:bob@biloxi.example.com",
    final: [{ field: "status", eq: 200 }],
    claims: { "call-records": { count: 1 } }
  })
]

export const checks: Checks = {
  "ring in time": (call) => {
    const ringing = call.messages.filter(({ status }) => status === 180)
    const rung = ringing.find(({ direction }) => direction === "sent")
    const heard = ringing.find(({ direction }) => direction === "received")
    if (rung === undefined || heard === undefined) return ["the ring does not reach the caller"]
    const ms = Math.round((heard.at - rung.at) * 1000)
    return ms <= 500 ? [] : [`the ring reaches the caller after ${ms} ms`]
  }
}
