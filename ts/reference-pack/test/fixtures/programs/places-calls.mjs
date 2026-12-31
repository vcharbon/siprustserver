#!/usr/bin/env node
/**
 * A program that a simulated lane names to place its drawn calls
 * (docs/testing/callfuzz.md), as small as its contract lets it be: it hosts no
 * system, and writes what one that refuses a folded header, and relays no audio,
 * would leave. A call of an even seed draws that header beside a jitter. A flag
 * beyond the contract ends it with exit 2.
 */
import * as fs from "node:fs"
import * as path from "node:path"

const PLAIN = "by=caller early=none then=bye win=sole 1xx=plain end=caller-bye talk=short xfer=none"
const FOLD = "head:fold"
const DRAWN = [FOLD, "jitter<50ms"]
const [CALLER, SYSTEM] = ["192.0.2.1:6000", "192.0.2.5:5060"]

/** Each flag of the contract, and whether it takes a value. */
const FLAGS = new Map([
  ...["lane", "scenario", "fuzz-seed", "fuzz-call-seed", "fuzz-cells", "fuzz-rate", "fuzz-only", "fuzz-stretch", "fuzz-audio", "fuzz-audio-by"],
  ...["cps", "duration", "out-dir", "message-records", "background-record-every", "metrics-addr"]
].map((flag) => [`--${flag}`, true]).concat(["fuzz-black-box", "message-records-whole", "list-shapes"].map((flag) => [`--${flag}`, false])))

const refuse = (why) => {
  console.error(`error: ${why}`)
  process.exit(2)
}

const stated = new Map()
const args = process.argv.slice(2)
for (let at = 0; at < args.length; at++) {
  const flag = args[at]
  if (!FLAGS.has(flag)) refuse(`${flag} is no flag of the contract`)
  stated.set(flag, [...(stated.get(flag) ?? []), FLAGS.get(flag) ? args[++at] : ""])
}
const last = (flag) => stated.get(flag)?.at(-1)
if (last("--lane") !== "paused") refuse(`${last("--lane")} is no lane of this program`)

/** The plainest call, each dimension that `filter` keeps values of at the first of them. */
const cellOf = (filter) => {
  const words = new Map(PLAIN.split(" ").map((word) => word.split("=")))
  for (const [name, values] of filter.split(",").filter((term) => term !== "" && !term.includes("!=")).map((term) => term.split("="))) {
    if (!words.has(name)) refuse(`no cell states ${name}=${values}`)
    words.set(name, values.split("|")[0])
  }
  return [...words].map((word) => word.join("=")).join(" ")
}
const cell = cellOf(last("--fuzz-cells") ?? "")
if (stated.has("--list-shapes")) process.exit(0)

const only = stated.get("--fuzz-only")
const isKept = (piece) => only === undefined || only.some((word) => piece.startsWith(word))

const message = (call, start, cseq) =>
  [
    start,
    `Via: SIP/2.0/UDP ${CALLER};branch=z9hG4bK-${call}-${cseq.replace(" ", "-")}`,
    "Max-Forwards: 70",
    "From: <sip:15550100@example.com>;tag=a",
    `To: <sip:15550101@example.com>${start.startsWith("INVITE") ? "" : ";tag=b"}`,
    `Call-ID: ${call}`,
    `CSeq: ${cseq}`,
    ...(start.startsWith("INVITE") ? [`Contact: <sip:15550100@${CALLER}>`] : []),
    "Content-Length: 0",
    "",
    ""
  ].join("\r\n")

const request = (method) => `${method} sip:15550101@example.com SIP/2.0`
const REFUSED = [[request("INVITE"), "1 INVITE"], ["SIP/2.0 400 Bad Request", "1 INVITE"], [request("ACK"), "1 ACK"]]
const ANSWERED = [[request("INVITE"), "1 INVITE"], ["SIP/2.0 200 OK", "1 INVITE"], [request("ACK"), "1 ACK"], [request("BYE"), "2 BYE"], ["SIP/2.0 200 OK", "2 BYE"]]

const dir = last("--out-dir")
for (const made of [dir, path.dirname(process.env.CALLFUZZ_DRAWS)]) fs.mkdirSync(made, { recursive: true })
const cps = Number(last("--cps"))
const startedMs = Date.now()
const talks = stated.has("--fuzz-audio")
const audio = path.join(last("--fuzz-audio") ?? dir, "audio.jsonl")
if (talks) fs.writeFileSync(audio, "")
const add = (file, line) => fs.appendFileSync(file, `${JSON.stringify(line)}\n`)
for (let n = 0; n < Math.round(cps * Number(last("--duration"))); n++) {
  const seed = stated.has("--fuzz-call-seed") ? BigInt(last("--fuzz-call-seed")) : BigInt(last("--fuzz-seed")) * 1000n + BigInt(n)
  const drawn = (seed % 2n === 0n ? DRAWN : DRAWN.slice(1)).filter(isKept)
  const fails = drawn.includes(FOLD)
  const call_id = `${seed}-${n}@example.com`
  const messages = fails ? REFUSED : ANSWERED
  for (const [at, [start, cseq]] of messages.entries()) {
    const [src, dst] = start.startsWith("SIP/2.0") ? [SYSTEM, CALLER] : [CALLER, SYSTEM]
    add(last("--message-records"), { t_ms: at * 10, call_id, leg: "caller", src, dst, fault: null, raw: message(call_id, start, cseq) })
  }
  add(process.env.CALLFUZZ_DRAWS, { token: `${n}`, seed: `0x${seed.toString(16)}`, call_id, desc: `${cell} | Wrap | generated_cell ${drawn.join(" ")}`.trim(), refusals: [], final_within_ms: null })
  const came = fails ? { ending: "rejected", producer_verdict: "status_400" } : { ending: "completed", producer_verdict: "ok:answered" }
  add(path.join(dir, "call-outcomes.jsonl"), { call_id, source: "simulated", shape: "fz_cell", ...came, failures: [], faults: { lost: 0, held: 0 } })
  if (talks && !fails) add(audio, { call_id, talked: true, held: [], unverified: [], findings: [{ check: "media", clause: "media-lost" }] })
}
const meta = { commandLine: process.argv.slice(1), target: SYSTEM, cps, startedMs, finishedMs: Date.now() }
fs.writeFileSync(path.join(dir, "load-result.json"), JSON.stringify({ meta }))
