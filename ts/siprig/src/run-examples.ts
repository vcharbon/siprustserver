/** The examples a session gives of a run (`run-module.ts`): a case written, a file of them, calls of several lengths, audio, a check in code, two runs compared. */
import type { Example } from "@sip/session"
import { fileURLToPath } from "node:url"

const at = (file: string): string => fileURLToPath(new URL(file, import.meta.url))

/** The page a case is written from. */
const PAGE = at("../../basic-case/README.md")

/** Where the fields of a basic case are declared. */
const FORM = at("../../basic-case/src/case.ts")

/** The calls of the reference pack, one a file. */
const CALLS = at("../../reference-pack/calls")

const CALL = `import { defineBasicCase } from "@sip/basic-case"
// Each field: ${FORM}. A system may take calls to some numbers only: the target of its lane in lanes() says which
const call = defineBasicCase({
  title: "a call answered",
  shape: "basic_call",
  caller: "sip:alice@atlanta.example.com",
  callee: "sip:bob@biloxi.example.com",
  final: [{ field: "status", eq: 200 }]
})`

/** Two runs compared: of the lanes `lane` and `other`, or one after the other where there is no other. */
const compared = (lane: string, other: string | undefined): Example =>
  other === undefined
    ? {
      topic: "run",
      title: "Compare two runs of the same cases",
      code: `
const cases = yield* load("cases.ts")
const before = yield* run(cases, { lane: "${lane}" })
const after = yield* run(cases, { lane: "${lane}" })
compare(before, after)`
    }
    : {
      topic: "run",
      title: "Run the same cases on two lanes at the same time and compare",
      code: `
const cases = yield* load("cases.ts")
const [before, after] = yield* Effect.all([run(cases, { lane: "${lane}" }), run(cases, { lane: "${other}" })], { concurrency: 2 })
compare(before, after)`
    }

/** The examples, run on `lane`, two runs compared with `other` where there is one. */
export const examplesOn = (lane: string, other: string | undefined): ReadonlyArray<Example> => [
  {
    topic: "run",
    title: "Write a case, run it and read its call",
    code: `
${CALL}
const first = yield* run(call, { lane: "${lane}" })
print(first, first.results[0]?.ladder())

// the next call
const invite = first.results[0]?.messages.find((message) => message.method === "INVITE")
invite?.header("From")
// How any other call is written, a message at a time: ${PAGE}`
  },
  {
    topic: "run",
    title: "Run the cases of a file of the workspace, and look at one that failed",
    code: `
const cases = yield* load("cases.ts")
const all = yield* run(cases, { lane: "${lane}", concurrency: 4 })
const red = all.results.filter((one) => one.status !== "pass")
print(all, red[0]?.failures, red[0]?.ladder())`
  },
  {
    topic: "run",
    title: "Run calls of several lengths: how long each rings, stays up, and who hangs up",
    code: `
const lasting = [1, 5, 15].map((seconds) =>
  defineBasicCase({
    title: \`up \${seconds} s\`,
    shape: "basic_call",
    params: { ringsMs: 500, holdsMs: seconds * 1000, ends: "callee" },
    caller: "sip:alice@atlanta.example.com",
    callee: "sip:bob@biloxi.example.com",
    final: [{ field: "status", eq: 200 }]
  })
)
const swept = yield* run(lasting, { lane: "${lane}" })
print(swept)`
  },
  {
    topic: "audio",
    title: "Have both parties talk, and read who heard whom",
    code: `
import { defineBasicCase } from "@sip/basic-case"
const talk = defineBasicCase({
  title: "both talk",
  shape: "basic_call",
  planes: ["signalling", "media"],
  params: { holdsMs: 3_000 },
  caller: "sip:alice@atlanta.example.com",
  callee: "sip:bob@biloxi.example.com",
  final: [{ field: "status", eq: 200 }]
})
const spoken = yield* run(talk, { lane: "${other ?? lane}", audio: "all" })
print(spoken, spoken.notes, spoken.results[0]?.heard)
// media/ of this directory holds a WAV file of what each party heard
print(spoken.results[0]?.bundle)
// For a hold and a resume, digits or audio before the answer, start from the calls written in
// ${CALLS}: hold-and-resume.ts, telephone-events.ts, early-media.ts`
  },
  {
    topic: "check",
    title: "Check in code what no expectation of a case can say, over the finished call",
    code: `
import { type CaseCheck, type Checks, defineBasicCase } from "@sip/basic-case"
const ringing = defineBasicCase({
  title: "ring in time",
  shape: "basic_call",
  caller: "sip:alice@atlanta.example.com",
  callee: "sip:bob@biloxi.example.com",
  final: [{ field: "status", eq: 200 }],
  claims: { "call-records": { count: 1 } }
})
// One text for each thing wrong; none is a pass
const inTime: CaseCheck = (call) => {
  const rings = call.messages.filter(({ status }) => status === 180)
  const rung = rings.find(({ direction }) => direction === "sent")
  const heard = rings.find(({ direction }) => direction === "received")
  if (rung === undefined || heard === undefined) return ["the ring does not reach the caller"]
  const ms = Math.round((heard.at - rung.at) * 1000)
  return ms <= 500 ? [] : [\`the ring reaches the caller after \${ms} ms\`]
}
const timed = yield* run({ ...ringing, check: inTime }, { lane: "${lane}" })
print(timed, timed.results[0]?.failures)
// To keep it, put all but the run in a file of the workspace, and after it the check by the title of its case:
//   export default [ringing]
//   export const checks: Checks = { "ring in time": inTime }`
  },
  compared(lane, other)
]

export * as RunExamples from "./run-examples.ts"
