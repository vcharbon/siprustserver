/** Where a lane file's `[fuzz]` table puts the parties of the drawn calls, the tables that leave two of them on one address or one on none, and the form of the table on each clock. */
import * as Result from "effect/Result"
import { describe, expect, it } from "vitest"
import * as Lane from "../src/lane.js"
import { LaneFuzz } from "../src/lane-fuzz.js"

/** The parties of a lane file whose `[fuzz]` table states `addresses`, or why the file is refused. */
const partiesIn = (addresses: Readonly<Record<string, string>>): LaneFuzz.Parties | string => {
  const lines = Object.entries(addresses).map(([key, address]) => `${key} = "${address}"`)
  const text = `system = "192.0.2.5:5060"\ncalled = "192.0.2.1:5060"\ncaller = "192.0.2.1"\n[sip]\nup = "start it"\n[fuzz]\nmatch = "to-user"\n${lines.join("\n")}\n`
  return Result.match(Lane.parse("lanes/lab.toml", text), {
    onFailure: ({ message }) => message,
    onSuccess: ({ fuzz }) => (fuzz === undefined ? "no [fuzz] table" : LaneFuzz.isByProgram(fuzz) ? "placed by a program" : LaneFuzz.partiesOf(fuzz))
  })
}

describe("the addresses of the parties of a drawn call", () => {
  it.each([
    ["a neighbour port for each one absent", { called: "[2001:db8::1]:5071" }, ["[2001:db8::1]:5070", "[2001:db8::1]:5071", "[2001:db8::1]:5072"]],
    ["the stated one for each other, in one spelling", { called: "192.0.2.1:1", caller: "192.0.2.2:05071", transfer: "[2001:DB8:0::3]:5071" }, ["192.0.2.2:5071", "192.0.2.1:1", "[2001:db8::3]:5071"]]
  ])("%s", (_, table, [caller, called, transfer]) => {
    expect(partiesIn(table)).toEqual({ caller, called, transfer })
  })

  it.each([
    ["as it is spelled", { called: "192.0.2.1:5071", caller: "192.0.2.1:5071" }],
    ["with a port spelled otherwise", { called: "192.0.2.1:5071", caller: "192.0.2.1:05071" }],
    ["with a host spelled otherwise", { called: "[2001:db8::1]:5071", transfer: "[2001:db8:0:0:0:0:0:1]:5071" }],
    ["by a neighbour port", { called: "192.0.2.1:5071", caller: "192.0.2.1:5072" }]
  ])("two parties never share one address, %s", (_, table) => {
    expect(partiesIn(table)).toMatch(/stands for two of/)
  })
})

/** Why a lane file on `clock` whose `[fuzz]` table holds `lines` is refused, or "read". */
const refusalOn = (clock: "real" | "simulated", lines: string): string => {
  const head = clock === "simulated" ? `clock = "simulated"` : `system = "192.0.2.5:5060"\ncalled = "192.0.2.1:5060"\ncaller = "192.0.2.1"`
  return Result.match(Lane.parse("lanes/lab.toml", `${head}\n[fuzz]\n${lines}\n`), { onFailure: ({ message }) => message, onSuccess: () => "read" })
}

describe("the form of the table is that of the lane's clock", () => {
  it.each([
    ["no address on a simulated lane", "simulated", `generator = "places-calls"\ncalled = "192.0.2.1:5071"`, /fuzz\.called: .* state generator/],
    ["no program beside a real clock", "real", `generator = "places-calls"\ncalled = "192.0.2.1:5071"\nmatch = "to-user"`, /fuzz\.generator: .* state called and match/],
    ["no program named from a directory nobody states", "simulated", `generator = "./places-calls"`, /fuzz\.generator: .*an absolute path/]
  ] as const)("%s", (_, clock, lines, why) => {
    expect(refusalOn(clock, lines)).toMatch(why)
  })
})
