/** Where a lane file's `[fuzz]` table puts the parties of the drawn calls, and the tables that leave two of them on one address or one on none. */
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
    onSuccess: ({ fuzz }) => (fuzz === undefined ? "no [fuzz] table" : LaneFuzz.partiesOf(fuzz))
  })
}

describe("the addresses of the parties of a drawn call", () => {
  it.each([
    ["a neighbour port for each one absent", { called: "192.0.2.1:5071" }, ["192.0.2.1:5070", "192.0.2.1:5071", "192.0.2.1:5072"]],
    ["an IPv6 host kept bracketed", { called: "[2001:db8::1]:5071" }, ["[2001:db8::1]:5070", "[2001:db8::1]:5071", "[2001:db8::1]:5072"]],
    ["the caller stated alone", { called: "192.0.2.1:5071", caller: "192.0.2.2:5071" }, ["192.0.2.2:5071", "192.0.2.1:5071", "192.0.2.1:5072"]],
    ["the transfer target stated alone", { called: "192.0.2.1:5071", transfer: "192.0.2.3:5071" }, ["192.0.2.1:5070", "192.0.2.1:5071", "192.0.2.3:5071"]],
    ["no port before needed", { called: "192.0.2.1:1", caller: "192.0.2.2:1" }, ["192.0.2.2:1", "192.0.2.1:1", "192.0.2.1:2"]],
    ["no port after needed", { called: "192.0.2.1:65535", transfer: "192.0.2.3:65535" }, ["192.0.2.1:65534", "192.0.2.1:65535", "192.0.2.3:65535"]]
  ])("%s", (_, table, [caller, called, transfer]) => {
    expect(partiesIn(table)).toEqual({ caller, called, transfer })
  })

  it.each([
    ["no port before", { called: "192.0.2.1:1" }, "fuzz.called: 192.0.2.1:1"],
    ["no port after", { called: "192.0.2.1:65535" }, "fuzz.called: 192.0.2.1:65535"],
    ["the caller on the called party's address", { called: "192.0.2.1:5071", caller: "192.0.2.1:5071" }, "fuzz: 192.0.2.1:5071"],
    ["the caller on the transfer target's neighbour port", { called: "192.0.2.1:5071", caller: "192.0.2.1:5072" }, "fuzz: 192.0.2.1:5072"],
    ["a called party on no port", { called: "192.0.2.1:0", caller: "192.0.2.2:5071", transfer: "192.0.2.3:5071" }, "fuzz: 192.0.2.1:0"]
  ])("%s refuses the file, by its name", (_, table, why) => {
    expect(partiesIn(table)).toMatch(new RegExp(`lanes/lab\\.toml.*${why.replaceAll(".", "\\.")}`, "s"))
  })
})
