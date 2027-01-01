/** What a lane file states of an end over TCP or TLS comes to: the parties the replay and the generator are given, and what a file that lacks a part of it is told. */
import * as Result from "effect/Result"
import { describe, expect, it } from "vitest"
import * as Lane from "../src/lane.js"
import * as LaneView from "../src/lane-view.js"

const FILE = "/lab/lanes/customer.toml"
const SIDES = `system = { caller_side = "192.0.2.10:5061", called_side = "192.0.2.10:5060" }`
const TLS = `transport = "tls"\nlistens = false\ncertificates = "../certificates"\nname = "customer"\nsystem_name = "sbc.example"`
const CORRELATED = `[correlation]\nstrategy = "to-user"`
const FUZZ = `[fuzz]\nmatch = "to-user"`

/** The parties of the replay and those of the generator of a lane file of `lines`, with where the generator binds each, or why the file is refused. */
const read = (...lines: ReadonlyArray<string>) =>
  Lane.parse(FILE, `${lines.join("\n")}\n`).pipe(
    Result.flatMap((lane) => LaneView.hostedOf({ id: "customer", file: FILE, lane, parts: new Map(), operations: new Map(), capabilities: new Set() }, "simulated")),
    Result.match({
      onFailure: ({ message }) => message,
      onSuccess: (view) => {
        const { fuzz } = view
        return { replay: LaneView.partiesOf(view), drawn: fuzz === undefined ? undefined : [fuzz.caller, fuzz.called, LaneView.fuzzPartiesOf(view, fuzz)] }
      }
    })
  )

const customer = (address: string, system: string) => ({
  address,
  transport: "tls",
  listens: false,
  outsides: [`sbc.example@${system}`],
  certificates: "/lab/certificates",
  name: "customer"
})

describe("an end over TCP or TLS", () => {
  it("is the calling party's, on the side of the system it calls, and the drawn calls follow it", () => {
    const party = customer("192.0.2.20:5061", "192.0.2.10:5061")
    expect(read(SIDES, `called = "192.0.2.21:5060"`, `[caller]\nat = "192.0.2.20:5061"`, TLS, CORRELATED, FUZZ)).toEqual({
      replay: [party],
      drawn: ["192.0.2.20:5061", "192.0.2.21:5060", [party]]
    })
  })

  it("is the called party's in the lane of the other direction, and the caller of a drawn call is at the caller's host", () => {
    const party = customer("192.0.2.20:5061", "192.0.2.10:5060")
    expect(read(SIDES, `caller = "192.0.2.21"`, `[called]\nat = "192.0.2.20:5061"`, TLS, CORRELATED, FUZZ)).toEqual({
      replay: [party],
      drawn: ["192.0.2.21:5060", "192.0.2.20:5061", [party]]
    })
  })

  it("keeps its transport where the table of the drawn calls states an address of its own", () => {
    const lane = read(SIDES, `caller = "192.0.2.21"`, `[called]\nat = "192.0.2.20:5061"\ntransport = "tcp"`, CORRELATED, FUZZ, `called = "192.0.2.20:5071"`)
    expect(lane).toMatchObject({ drawn: [undefined, "192.0.2.20:5071", [{ address: "192.0.2.20:5071", transport: "tcp", listens: true, outsides: ["192.0.2.10:5060"] }]] })
  })

  it.each([
    ["no names nor certificates", [`called = "192.0.2.21:5060"`, `[caller]\nat = "192.0.2.20:5061"\ntransport = "tls"`, CORRELATED], /target\.caller: an end over TLS states certificates.*name.*system_name/],
    ["no port", [`called = "192.0.2.21:5060"`, `[caller]\nat = "192.0.2.20"\ntransport = "tcp"`, CORRELATED], /target\.caller: .*state it with its port, "192\.0\.2\.20:5060"/],
    ["nothing to tell its calls apart by", [`called = "192.0.2.21:5060"`, `[caller]\nat = "192.0.2.20:5061"\ntransport = "tcp"`], /correlation: .*\[correlation\] strategy = "to-user"/],
    ["a called party on any port", [`called = "192.0.2.21"`, `[caller]\nat = "192.0.2.20:5061"\ntransport = "tcp"`, CORRELATED], /called: .*state each with its port/],
    ["listens over UDP", [`called = "192.0.2.21:5060"`, `[caller]\nat = "192.0.2.20"\nlistens = false`, CORRELATED], /target\.caller\.listens: .*state transport/],
    ["a certificate over TCP", [`called = "192.0.2.21:5060"`, `[caller]\nat = "192.0.2.20:5061"\ntransport = "tcp"\nname = "customer"`, CORRELATED], /target\.caller\.name: .*state transport = "tls"/]
  ])("of a file that states %s, the fault says what to state", (_, lines, says) => {
    expect(read(SIDES, ...lines)).toMatch(says)
  })

  it.each([
    ["a system", `system = "192.0.2.10:5061"\ncalled = "192.0.2.21:5060"\n[caller]\nat = "192.0.2.20:5061"\ntransport = "tcp"`, "caller"],
    ["no system", `[called]\nat = "192.0.2.20:5061"\n${TLS}`, "called"],
    ["a target", `[target.called]\naddresses = ["192.0.2.20:5061"]\n${TLS}\n[[target.chain]]\nname = "in-process"\nmedia = false\ncall_id = "replaced"`, "target.called"]
  ])("is of no simulated lane, whose calls a program places in its own process: the fault of one stating %s says so", (_, lines, end) => {
    expect(read(`clock = "simulated"`, lines, `[fuzz]\ngenerator = "places-calls"`)).toContain(`${end}.transport: a simulated lane's system runs in process`)
  })
})
