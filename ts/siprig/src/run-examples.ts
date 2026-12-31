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

/** What builds a call with audio part by part, by the name a pack offers it under. */
const KIT = "@sip/reference-pack/calls/shared/media/kit.ts"

/** What an example imports it by: its name where `imports` holds it, else its path here, which a saved case keeps to this machine. */
const kitIn = (imports: ReadonlyArray<string>): string => (imports.includes(KIT) ? KIT : `${CALLS}/shared/media/kit.ts`)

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

/** The lanes the examples run on. */
export interface On {
  readonly lane: string
  /** A second one, that two runs are compared with. */
  readonly other?: string | undefined
  /** One that carries media: without it no example has audio. */
  readonly audio?: string | undefined
  /** The modules the pack offers to import by name. */
  readonly imports?: ReadonlyArray<string> | undefined
}

/** A call both parties talk in, then one held and resumed, on `lane`, which carries media, written with the kit `kit`. */
const heardOn = (lane: string, kit: string): ReadonlyArray<Example> => [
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
  callee: "sip:5550101@biloxi.example.com",
  final: [{ field: "status", eq: 200 }]
})
const spoken = yield* run(talk, { lane: "${lane}", audio: "all" })
print(spoken, spoken.notes, spoken.results[0]?.heard, spoken.results[0]?.audio)
// \`audio\` has one WAV for each party, as long as the call: its second 2 is second 2 of \`from\`, \`to\` and the messages. \`lacks\` says what a file does not hold, and why
// For digits or audio before the answer, start from the calls written in
// ${CALLS}: telephone-events.ts, early-media.ts`
  },
  {
    topic: "audio",
    title: "Hold a call and resume it",
    code: `
import { MediaCall } from "${kit}"
// Relayed: the system passes the hold on to the other party. For one that answers it itself, as FreeSWITCH does: { reinvites: "answered" }
const call = new MediaCall({ reinvites: "relayed" }, "sip:5550102@biloxi.example.com")
const { answered, acked } = call.connect()
const onHold = call.reoffer({ from: answered, ms: 1200 }, { direction: "sendonly" }, { direction: "recvonly" })
const resumed = call.reoffer({ from: onHold, ms: 2000 })
call.says("A", answered).talk({ ms: 1160 }).at(resumed).talk({ ms: 1000 })
call.says("B", acked).talk({ ms: 1140 }).at(onHold).talk({ ms: 1940, heard: "nothing" }).at(resumed).talk({ ms: 1000 })
call.hangUp(resumed, 1200)
const held = call.cell({ title: "hold and resume", note: "Alice hears nothing of Bob while she holds him" })
const paused = yield* run(held, { lane: "${lane}", audio: "all" })
print(paused, paused.results[0]?.heard)
// To keep it, put all but the run in a file of the workspace, and after it: export default [held]`
  }
]

/** The examples on the lanes `on`. */
export const examplesOn = ({ audio, imports = [], lane, other }: On): ReadonlyArray<Example> => [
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
import { defineBasicCase } from "@sip/basic-case"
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
  ...(audio === undefined ? [] : heardOn(audio, kitIn(imports))),
  compared(lane, other)
]

export * as RunExamples from "./run-examples.ts"
