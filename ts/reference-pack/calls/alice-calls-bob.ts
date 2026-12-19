/**
 * The basic calls of this directory, in the minimal case form (`@sip/basic-case`): Alice calls
 * Bob, who rings and answers, and Alice hangs up; Alice calls Bob, who is busy (486). Each claims
 * the one call record the system writes. The answered call asks for its signalling and its media:
 * each party talks 600 ms from its leg's answer, played with real RTP on a lane that carries
 * media, while a lane that carries signalling alone (the simulated one) runs its signalling and
 * reports its media not exercised. Every cell id starts with the file's name.
 */
import { defineBasicCase } from "@sip/basic-case"

export default [
  defineBasicCase({
    title: "alice calls bob",
    shape: "basic_call",
    caller: "sip:alice@atlanta.example.com",
    callee: "sip:bob@biloxi.example.com",
    final: [{ field: "status", eq: 200 }],
    claims: { "call-records": { count: 1 } },
    planes: ["signalling", "media"]
  }),
  defineBasicCase({
    title: "alice calls bob, who is busy",
    shape: "invite_reject",
    params: { status: 486 },
    caller: "sip:alice@atlanta.example.com",
    callee: "sip:bob@biloxi.example.com",
    final: [{ field: "status", eq: 486 }],
    claims: { "call-records": { count: 1 } }
  })
]
