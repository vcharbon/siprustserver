/**
 * The base's case generator (`src/cut/base-generator.ts`), run as a cut runs
 * it (`Generator.BASE`): a work list that does not read is refused whole, exit
 * 2 naming the list, and no capture gets a manifest line; the Call-ID
 * derivation `--call-id-derivation` names joins a capture's legs alike in the
 * cut and in the assembly of its cases; the leg rules `--correlation-rules`
 * names join legs beside it, and a document that does not project their
 * headers is not cut; where none is named, the default set joins them, and a
 * document that does not project its headers is cut without it, its line
 * saying so; a rule file that does not read as leg rules is refused whole,
 * exit 2 naming it. A call through an element on two addresses that keeps
 * the Call-ID is cut with its called side where `--stated-sut` names both
 * addresses for its capture, and as a call dialling nobody where the address
 * is detected; dialled by number, its called leg is claimed by R-URI position
 * and its callee states no dial form, the claim the interpreter takes by
 * arrival order on the only called leg of its endpoint, and its cut is, file
 * for file, the case the interpreter's run ladder replays ({@link LADDER_CASE});
 * a statement that does not read is refused whole, exit 2 naming it. A call the
 * element re-routes once Bob failed is cut as one called branch of two
 * attempts, Bob's stating why the call moved on: the 503 he answered, or the
 * transaction timeout of an INVITE he answered nothing to; each cut is, file
 * for file, a case the interpreter lints and compiles ({@link REROUTED_CASES}),
 * and its ladder replays the 503's, Bob and Carol each claimed by arrival on an
 * endpoint of their own. A call whose party cannot build a step it sends (its
 * From host a bare number, or a PRACK of a reliable provisional the capture
 * lost on its side) is refused as `source-step-unsendable`, and only that call
 * of its capture; a From the element alone sends is no party's step. A
 * document the lint cannot read fails its case by id; a lint that fails leaves
 * its capture not cut, and the run goes on.
 */
import { Pivot } from "@sip/contracts"
import { spawnSync } from "node:child_process"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { afterAll, describe, expect, it } from "vitest"
import { serialHuntFlows } from "../../../pipeline/test/fixtures.js"
import { calleeLeg, callerLeg, linkedDoc, linkedHuntFlows } from "../../../pipeline/test/linked-legs.js"
import { BASE } from "../../src/cut/generator.js"
import { DEFAULT_RULES } from "../../src/cut/leg-rules.js"
import { type BobAnswers, reroutedThroughElementFlows } from "./rerouted-through-element.js"
import {
  ALICE,
  BOB,
  ELEMENT_ADDRESSES,
  ELEMENT_CALLED_SIDE,
  ELEMENT_CALLER_SIDE,
  NUMERIC_BOB,
  throughElementFlows
} from "./through-element.js"
import { lostReliableFlows, numericHostFlows, oneOfTwoUnsendableFlows, relayedNumericHostFlows } from "./unsendable-flows.js"

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "base-generator-test-"))
afterAll(() => fs.rmSync(dir, { recursive: true, force: true }))

/**
 * The case directory the interpreter's run ladder replays, relative to this
 * file: the cut of the numeric call through the element, as the generator
 * writes it (`vitest run -u` rewrites it from the cut).
 */
const LADDER_CASE = "../../../../crates/pivot-interpreter/tests/fixtures/through-element-numeric-1"

/**
 * The case directories of the re-routed call the interpreter's plan
 * compilation lints and compiles, relative to this file, by what Bob answered:
 * their cuts as the generator writes them (`vitest run -u` rewrites them).
 */
const REROUTED_CASES: Readonly<Record<BobAnswers, string>> = {
  "503": "../../../../crates/pivot-interpreter/tests/fixtures/rerouted-after-503-1",
  nothing: "../../../../crates/pivot-interpreter/tests/fixtures/rerouted-after-silence-1"
}

/** Every file under `root` but its links (a case's `scenario.json`), named relative to it, in path order. */
const filesUnder = (root: string): ReadonlyArray<string> =>
  fs.readdirSync(root, { recursive: true, encoding: "utf8" })
    .filter((name) => fs.lstatSync(path.join(root, name)).isFile())
    .sort()

/**
 * The generator run over the work list at `list`, linting with the binary
 * `lint` names where it names one: its exit status, its stdout and stderr, and
 * whether it wrote a manifest.
 */
const generate = (list: string, extra: ReadonlyArray<string> = [], lint?: string) => {
  const manifest = path.join(dir, `${path.basename(list)}.manifest.jsonl`)
  const [command, ...args] = BASE.argv
  const env = lint === undefined ? process.env : { ...process.env, PIVOT_SCHEMA_BIN: lint }
  const run = spawnSync(command!, [...args, "--work-list", list, "--manifest", manifest, ...extra], { cwd: BASE.cwd, encoding: "utf8", env })
  return { status: run.status, stdout: run.stdout, stderr: run.stderr, manifest: fs.existsSync(manifest) }
}

/** An executable lint stand-in at `name` in the test directory, running `script` under `sh`. */
const lintStandIn = (name: string, script: string): string => {
  const file = path.join(dir, name)
  fs.writeFileSync(file, `#!/bin/sh\n${script}\n`, { mode: 0o755 })
  return file
}

/** The headers the default rule set reads off a projection: its `Call-ID` side is the leg's own. */
const DEFAULT_HEADERS = ["X-CID"]

const CALLER = "caller-1@192.0.2.9"
const CALLEE = "callee-1@192.0.2.1"

/** The generator run over a capture `name` whose flows document is `flows`, with `extra` arguments: its manifest's lines, its stdout and its out directory. */
const run = (name: string, flows: unknown, extra: ReadonlyArray<string>, lint?: string) => {
  const capture = `${name}.pcap`
  const srcDir = path.join(dir, name, "src")
  const outDir = path.join(dir, name, "out")
  fs.mkdirSync(srcDir, { recursive: true })
  fs.writeFileSync(path.join(srcDir, `${capture}.flows.json`), JSON.stringify(flows))
  const list = path.join(dir, `${name}.json`)
  fs.writeFileSync(list, JSON.stringify([{ capture, srcDir, outDir }]))
  const { status, stderr, stdout } = generate(list, extra, lint)
  expect(status, stderr).toBe(0)
  const manifest = path.join(dir, `${name}.json.manifest.jsonl`)
  const lines = fs.readFileSync(manifest, "utf8").split("\n").filter((line) => line !== "").map((line) => JSON.parse(line) as unknown)
  return { lines, stdout, outDir }
}

/** The cases the generator cut of a capture `name` whose flows document is `flows`, each refusal as `<case> <reason>`, and its stdout. */
const casesOf = (name: string, flows: unknown, extra: ReadonlyArray<string>, lint?: string) => {
  const { outDir, stdout } = run(name, flows, extra, lint)
  const excluded = path.join(outDir, "excluded.json")
  const refused = fs.existsSync(excluded)
    ? (JSON.parse(fs.readFileSync(excluded, "utf8")) as ReadonlyArray<{ caseId: string; reason: string }>).map((r) => `${r.caseId} ${r.reason}`)
    : []
  return { cases: fs.readdirSync(path.join(outDir, "cases")).sort(), refused: refused.sort(), stdout }
}

/** The one case `name` of a run's out directory, decoded. */
const pivotOf = (outDir: string, name: string) =>
  Pivot.decodePivotSync(JSON.parse(fs.readFileSync(path.join(outDir, "cases", name, `${name}.v3.json`), "utf8")) as unknown)

/** A SUT statement at `name` in the test directory naming `addresses` for each capture of `captures`. */
const statementFile = (name: string, captures: ReadonlyArray<string>, addresses: ReadonlyArray<string>): string => {
  const file = path.join(dir, name)
  const stated = Object.fromEntries(captures.map((capture) => [capture, { addresses, reason: "the element's two sides" }]))
  fs.writeFileSync(file, JSON.stringify({ captures: stated }))
  return file
}

/** Per call of `pivot`: its attempts' final statuses, and whether each attempt's endpoint is one no caller actor stands on. */
const dialsOf = (pivot: ReturnType<typeof pivotOf>) => {
  const actorOf = (leg: string) => pivot.actors.find((actor) => actor.id === pivot.legs.find((l) => l.id === leg)?.actor)
  const callerEndpoints = new Set(pivot.actors.filter((actor) => actor.kind === "uac").map((actor) => actor.endpoint))
  return pivot.calls.map((call) =>
    call.attempts.map((attempt) => [attempt.final?.status, !callerEndpoints.has(actorOf(attempt.leg)?.endpoint ?? "")])
  )
}

/** A rule file at `name` in the test directory holding `rules`. */
const ruleFile = (name: string, rules: ReadonlyArray<unknown>): string => {
  const file = path.join(dir, name)
  fs.writeFileSync(file, JSON.stringify({ version: 0, rules }))
  return file
}

describe("the base generator", () => {
  it("refuses a work list that is no list of captures, exit 2, naming it", () => {
    const list = path.join(dir, "not-a-list.json")
    fs.writeFileSync(list, JSON.stringify({ capture: "one.pcap" }))
    const { status, stderr, manifest } = generate(list)
    expect([status, manifest]).toEqual([2, false])
    expect(stderr).toContain(`the work list ${list} does not read`)
  })

  it("assembles a serial hunt under counter-prefix as one called branch of two attempts", () => {
    const { outDir } = run("hunt", { ...serialHuntFlows(), emit_headers: DEFAULT_HEADERS }, ["--call-id-derivation", "counter-prefix"])
    const pivot = pivotOf(outDir, "hunt-1")
    expect(pivot.calls.flatMap((call) => call.attempts).map((a) => [a.branch, a.position, a.final?.status])).toEqual([
      [0, 0, 486],
      [0, 1, 200]
    ])
    expect(pivot.calls[0]!.attempts[1]!.join_evidence).toBe(
      "the attempts' Call-IDs are application-server derivations of one base call"
    )
  })

  it("assembles a serial hunt whose attempts' X-CID names the caller leg as one branch, the evidence naming the rule", () => {
    const { outDir } = run("xcid-hunt", linkedHuntFlows("X-CID"), [])
    const pivot = pivotOf(outDir, "xcid-hunt-1")
    expect(pivot.calls.flatMap((call) => call.attempts).map((a) => [a.branch, a.position, a.final?.status])).toEqual([
      [0, 0, 486],
      [0, 1, 200]
    ])
    expect(pivot.calls[0]!.attempts[1]!.join_evidence).toBe(
      `the attempts were set up off one call, joined by the leg rule "asterisk-x-cid"`
    )
  })

  it("joins a callee leg to the caller leg its X-CID names under the default rule set, and keeps them apart under none", () => {
    const flows = linkedDoc([callerLeg(CALLER, 0), calleeLeg(CALLEE, 10, CALLER, "X-CID")], DEFAULT_HEADERS)
    const joined = casesOf("xcid", flows, [])
    expect([joined.cases, joined.refused], "the default set: one case of both legs").toEqual([["xcid-1"], []])
    expect(joined.stdout, "the default rule applied: nothing skipped").not.toContain("is skipped")
    expect(
      casesOf("xcid-none", flows, ["--correlation-rules", ruleFile("no.rules.json", [])]),
      "no rule: the caller leg misses its dial, the callee leg its upstream leg"
    ).toMatchObject({
      cases: [],
      refused: ["xcid-none-1 source-dial-not-captured", "xcid-none-2 missing-upstream-leg"]
    })
  })

  it("cuts a capture not projecting the default rule's header without it, saying so once, naming the rule and both remedies", () => {
    const { lines, stdout, outDir } = run("unprojected", { ...serialHuntFlows(), emit_headers: [] }, ["--call-id-derivation", "counter-prefix"])
    expect(lines).toEqual([{ capture: "unprojected.pcap", cut: true, cases: 1 }])
    expect(fs.readdirSync(path.join(outDir, "cases")), "the derivation alone joins its legs").toEqual(["unprojected-1"])
    const said = stdout.split("\n").filter((line) => line.includes("is skipped"))
    expect(said).toEqual([
      `[cut] unprojected.pcap: the default leg rule "asterisk-x-cid" is skipped: the flows document does not project X-CID; ` +
      "project it through the deployment's Tools.emitHeaders, or name a rule set with --correlation-rules"
    ])
  })

  it("does not cut a capture not projecting a header of a rule set named, naming Tools.emitHeaders", () => {
    const flows = linkedDoc([callerLeg(CALLER, 0), calleeLeg(CALLEE, 10, CALLER, "X-CID")], [])
    const { lines } = run("unprojected-named", flows, ["--correlation-rules", DEFAULT_RULES])
    expect(lines).toHaveLength(1)
    expect(lines[0]).toMatchObject({ capture: "unprojected-named.pcap", cut: false })
    expect(String((lines[0] as { error?: string }).error)).toContain(
      `the leg rule "asterisk-x-cid" reads X-CID: name X-CID in the deployment's Tools.emitHeaders`
    )
  })

  it("refuses a rule file holding a rule no cut reads, exit 2, naming it, and cuts no capture", () => {
    const rules = ruleFile("retry.rules.json", [{ name: "busy", kind: "retry", finals: ["486"], window_ms: 1000 }])
    const list = path.join(dir, "retry-list.json")
    fs.writeFileSync(list, JSON.stringify([]))
    const { status, stderr, manifest } = generate(list, ["--correlation-rules", rules])
    expect([status, manifest]).toEqual([2, false])
    expect(stderr).toContain(`the rule file ${rules} does not read`)
    expect(stderr).toContain("busy (retry)")
  })

  it("refuses a rule file whose pattern does not compile, exit 2, naming the rule and the side, and cuts no capture", () => {
    const rules = ruleFile("broken.rules.json", [{
      name: "broken",
      kind: "header-pair",
      left: { header: "Call-ID", pattern: "(?<key>[)" },
      right: { header: "X-CID", pattern: "^(?<key>\\S+)$" }
    }])
    const list = path.join(dir, "broken-list.json")
    fs.writeFileSync(list, JSON.stringify([{ capture: "broken.pcap", srcDir: path.join(dir, "broken", "src"), outDir: path.join(dir, "broken", "out") }]))
    const { status, stderr, manifest } = generate(list, ["--correlation-rules", rules])
    expect([status, manifest]).toEqual([2, false])
    expect(stderr).toContain(`the rule file ${rules} does not read`)
    expect(stderr).toContain(`rule "broken": "left.pattern" does not compile`)
  })

  it("cuts a call through an element stated on its two addresses with its called side, answered on an endpoint no caller stands on", () => {
    const statement = statementFile("element.sut.json", ["element.pcap"], ELEMENT_ADDRESSES)
    const { outDir, stdout } = run("element", throughElementFlows(), ["--stated-sut", statement])
    expect(stdout, "a capture the statement names").not.toContain("the SUT statement names no capture")
    expect(fs.readdirSync(path.join(outDir, "cases"))).toEqual(["element-1"])
    expect(fs.existsSync(path.join(outDir, "excluded.json")), "nothing refused").toBe(false)
    expect(dialsOf(pivotOf(outDir, "element-1")), "one attempt, answered by the called side").toEqual([[[200, true]]])
  })

  it("cuts that call to a numeric Bob with its one called leg claimed by R-URI position, its callee stating no dial form", () => {
    const statement = statementFile("numeric.sut.json", ["numeric.pcap"], ELEMENT_ADDRESSES)
    const { outDir } = run("numeric", throughElementFlows(NUMERIC_BOB), ["--stated-sut", statement])
    const pivot = pivotOf(outDir, "numeric-1")
    const receiving = pivot.legs.filter((leg) => leg.dir === "in")
    const callee = pivot.calls[0]?.attempts[0]?.callee.identity
    expect(receiving.map((leg) => pivot.actors.find((actor) => actor.id === leg.actor)?.claim)).toEqual([{ by: "ruri-pos" }])
    expect(pivot.identities.find((identity) => identity.name === callee)?.forms ?? []).toEqual([])
    expect(
      pivot.identities.find((identity) => identity.name === callee),
      "the user the called side was dialled at, which the interpreter checks a claim by arrival against"
    ).toMatchObject({ kind: "unknown", observed: "+15555550101" })
  })

  it("cuts that call into the case the run ladder replays, its document and each offer and answer byte for byte", async () => {
    const statement = statementFile("through-element-numeric.sut.json", ["through-element-numeric.pcap"], ELEMENT_ADDRESSES)
    const { outDir } = run("through-element-numeric", throughElementFlows(NUMERIC_BOB), ["--stated-sut", statement])
    const cut = path.join(outDir, "cases", "through-element-numeric-1")
    const files = filesUnder(cut)
    const written = new Map(files.map((file) => [file, fs.readFileSync(path.join(cut, file), "utf8")]))
    for (const [file, text] of written) {
      await expect(text, file).toMatchFileSnapshot(path.join(LADDER_CASE, file))
    }
    expect(files, "the ladder's case holds the cut's files and no other").toEqual(
      filesUnder(path.resolve(import.meta.dirname, LADDER_CASE))
    )
    const bodies = [...written].filter(([file]) => file.endsWith(".sdp"))
    expect(bodies, "an offer and an answer on each side").toHaveLength(4)
    expect(
      bodies.filter(([, text]) => !/^([^\r\n]*\r\n)+$/.test(text)).map(([file]) => file),
      "every body line ends CRLF: a file snapshot folds its CRLF to LF where the text it takes holds none"
    ).toEqual([])
  })

  it.each([
    ["503", 503, "external:503", "callee final 503 rejected the attempt INVITE"],
    ["nothing", undefined, "transaction-timeout", "no response to the attempt INVITE reached the vantage, and the next attempt was dialled 32010 ms after it, once its transaction's 64·T1 had run out"]
  ] as const)(
    "cuts a call the element re-routes once Bob answered %s as one branch of two attempts, Bob's stating why the call moved on, into the case the interpreter compiles",
    async (answers, final, cause, evidence) => {
      const name = path.basename(REROUTED_CASES[answers]).replace(/-1$/, "")
      const statement = statementFile(`${name}.sut.json`, [`${name}.pcap`], ELEMENT_ADDRESSES)
      const { outDir } = run(name, reroutedThroughElementFlows(answers), ["--stated-sut", statement])
      expect(fs.existsSync(path.join(outDir, "excluded.json")), "nothing refused").toBe(false)
      const cut = path.join(outDir, "cases", `${name}-1`)
      const files = filesUnder(cut)
      for (const file of files) {
        await expect(fs.readFileSync(path.join(cut, file), "utf8"), file).toMatchFileSnapshot(path.join(REROUTED_CASES[answers], file))
      }
      expect(files, "the interpreter's case holds the cut's files and no other").toEqual(
        filesUnder(path.resolve(import.meta.dirname, REROUTED_CASES[answers]))
      )
      const attempts = pivotOf(outDir, `${name}-1`).calls.flatMap((call) => call.attempts)
      expect(attempts.map((a) => [a.branch, a.position, a.final?.status, a.cause])).toEqual([
        [0, 0, final, cause],
        [0, 1, 200, undefined]
      ])
      expect(attempts[0]!.cause_evidence, "the document says why the call moved on").toContain(evidence)
    }
  )

  it("cuts that call with the detected address where the statement names another capture: it dials nobody, refused", () => {
    const statement = statementFile("other.sut.json", ["other.pcap"], ELEMENT_ADDRESSES)
    const cut = casesOf("element-detected", throughElementFlows(), ["--stated-sut", statement])
    expect(cut).toMatchObject({
      cases: [],
      refused: ["element-detected-1 source-dial-not-captured"]
    })
    expect(cut.stdout).toContain(
      `[cut] element-detected.pcap: the SUT statement names no capture "element-detected.pcap": cut with the detected address`
    )
  })

  it.each([
    ["numeric-host", numericHostFlows],
    ["lost-reliable", lostReliableFlows]
  ] as const)("refuses a call through the element whose party cannot build a step it sends: %s", (name, flows) => {
    const statement = statementFile(`${name}.sut.json`, [`${name}.pcap`], ELEMENT_ADDRESSES)
    expect(casesOf(name, flows(), ["--stated-sut", statement])).toMatchObject({
      cases: [],
      refused: [`${name}-1 source-step-unsendable`]
    })
  })

  it("cuts a call whose bare-number From only the element sends, Bob expecting it", () => {
    const statement = statementFile("relayed-numeric.sut.json", ["relayed-numeric.pcap"], ELEMENT_ADDRESSES)
    expect(casesOf("relayed-numeric", relayedNumericHostFlows(), ["--stated-sut", statement])).toMatchObject({
      cases: ["relayed-numeric-1"],
      refused: []
    })
  })

  it("refuses, of two calls in one capture, only the one whose party cannot build a step", () => {
    const statement = statementFile("one-of-two.sut.json", ["one-of-two.pcap"], ELEMENT_ADDRESSES)
    expect(casesOf("one-of-two", oneOfTwoUnsendableFlows(), ["--stated-sut", statement])).toMatchObject({
      cases: ["one-of-two-2"],
      refused: ["one-of-two-1 source-step-unsendable"]
    })
  })

  it("fails the case whose document the lint cannot read, by its id, and cuts the capture", () => {
    const unread = lintStandIn(
      "unread-lint",
      `while IFS= read -r line; do echo '{"diagnostics":[{"rule":"schema/parse","severity":"error","path":"$","message":"no pivot","hint":""}]}'; done`
    )
    const statement = statementFile("unread.sut.json", ["unread.pcap"], ELEMENT_ADDRESSES)
    const { lines, stdout } = run("unread", throughElementFlows(), ["--stated-sut", statement], unread)
    expect(lines).toEqual([{ capture: "unread.pcap", cut: true, cases: 0 }])
    expect(stdout).toContain("[cut] unread-1: FAILED the lint could not read the document: schema/parse: no pivot")
  })

  it("does not cut a capture whose lint fails, saying why, and goes on to the next capture", () => {
    const old = lintStandIn("old-lint", `echo "error: unexpected argument '--lines' found" >&2\nexit 2`)
    const statement = statementFile("old-lint.sut.json", ["old-a.pcap", "old-b.pcap"], ELEMENT_ADDRESSES)
    const work = ["old-a", "old-b"].map((name) => {
      const srcDir = path.join(dir, name, "src")
      fs.mkdirSync(srcDir, { recursive: true })
      fs.writeFileSync(path.join(srcDir, `${name}.pcap.flows.json`), JSON.stringify(throughElementFlows()))
      return { capture: `${name}.pcap`, srcDir, outDir: path.join(dir, name, "out") }
    })
    const list = path.join(dir, "old-lint.json")
    fs.writeFileSync(list, JSON.stringify(work))
    const { status, stderr } = generate(list, ["--stated-sut", statement], old)
    expect(status, stderr).toBe(0)
    const lines = fs.readFileSync(path.join(dir, "old-lint.json.manifest.jsonl"), "utf8").split("\n").filter((l) => l !== "")
      .map((line) => JSON.parse(line) as { capture: string; cut: boolean; error?: string })
    expect(lines.map((line) => [line.capture, line.cut])).toEqual([["old-a.pcap", false], ["old-b.pcap", false]])
    for (const line of lines) expect(line.error).toBe(`the document lint failed: ${old} exited 2: error: unexpected argument '--lines' found`)
  })

  it("does not cut a capture whose statement names a set no dialog-creating INVITE enters, saying so", () => {
    const statement = statementFile("absent.sut.json", ["absent.pcap"], ["198.51.100.7"])
    const { lines, stdout } = run("absent", throughElementFlows(), ["--stated-sut", statement])
    expect(lines).toEqual([{
      capture: "absent.pcap",
      cut: false,
      cases: 0,
      error: "absent.pcap: the SUT statement cuts no call: no dialog-creating INVITE of the capture enters the stated set (198.51.100.7)"
    }])
    expect(stdout).toContain("[cut] absent.pcap: not cut: absent.pcap: the SUT statement cuts no call")
  })

  it("does not cut a capture whose statement names every address its calls travel between, no peer left, saying so", () => {
    const every = [ALICE, ELEMENT_CALLER_SIDE, ELEMENT_CALLED_SIDE, BOB].map((sock) => sock.split(":")[0]!)
    const statement = statementFile("every.sut.json", ["every.pcap"], every)
    const { lines } = run("every", throughElementFlows(), ["--stated-sut", statement])
    expect(lines).toMatchObject([{ capture: "every.pcap", cut: false }])
    expect((lines[0] as { error: string }).error).toContain("no peer is left")
  })

  it("refuses a SUT statement that does not read, exit 2, naming it, and cuts no capture", () => {
    const statement = path.join(dir, "no-addresses.sut.json")
    fs.writeFileSync(statement, JSON.stringify({ captures: { "one.pcap": { addresses: [], reason: "none" } } }))
    const list = path.join(dir, "statement-list.json")
    fs.writeFileSync(list, JSON.stringify([]))
    const { status, stderr, manifest } = generate(list, ["--stated-sut", statement])
    expect([status, manifest]).toEqual([2, false])
    expect(stderr).toContain(`the SUT statement ${statement} does not read`)
  })
})
