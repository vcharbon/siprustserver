/** What a refused file is told of the key at fault: what is wrong with it, then the key's own description. */
import * as Result from "effect/Result"
import { expect, it } from "vitest"
import * as Collector from "../src/collector.js"
import { describing } from "../src/fields.js"
import { OF_THE_RIG } from "../src/formats.js"
import * as Lane from "../src/lane.js"

const LANE = `system = "192.0.2.10:5060"\ncalled = "192.0.2.21"\n`
const COLLECTOR = `schema = "collector.v1"\nname = "log"\nscope = "batch"\n`

const describedIn = (format: string, ...path: ReadonlyArray<string>) => describing(OF_THE_RIG.find(({ name }) => name === format)!.fields(), path)

const refused = (read: Result.Result<unknown, { readonly reason: string }>) => Result.match(read, { onFailure: ({ reason }) => reason, onSuccess: () => "read" })

it.each([
  ["a value of a lane", Lane.parse("lab.toml", `${LANE}[correlation]\nstrategy = "user"\n`), /^correlation\.strategy: Expected /, ["lane", "correlation", "strategy"]],
  ["an element of a lane's list", Lane.parse("lab.toml", `${LANE}[differences]\nclasses = [{ name = "a", headers = ["Via"] }]\n`), /^differences\.classes\[0\]\.reason: Missing key\. /, ["lane", "differences", "classes", "[]", "reason"]],
  ["a table of a lane that is read apart", Lane.parse("lab.toml", `${LANE}[fuzz]\ncalled = "192.0.2.21:5060"\nmatch = "user"\n`), /^fuzz\.match: Expected /, ["lane", "fuzz", "match"]],
  ["a name of a lane's closed list", Lane.parse("lab.toml", `known_bugs = ["typo"]\n${LANE}`), /^known_bugs\[0\]: Expected "/, ["lane", "known_bugs"]],
  ["a value under a name the lane chooses", Lane.parse("lab.toml", `${LANE}[collectors]\nexclude = "log"\n`), /^collectors\.exclude: Expected /, ["lane", "collectors"]],
  ["the system of a short form", Lane.parse("lab.toml", `system = 5\n`), /^system: Expected /, ["lane", "system"]],
  ["the called end of a short form", Lane.parse("lab.toml", `system = "192.0.2.10:5060"\ncalled = 5\n`), /^called: Expected /, ["lane", "called"]],
  ["how a short form is run", Lane.parse("lab.toml", `managed = "yes"\n${LANE}`), /^managed: Expected boolean\. /, ["lane", "managed"]],
  ["a key a manifest lacks", Collector.parse("collector.toml", COLLECTOR), /^run: Missing key\. /, ["collector.toml", "run"]]
])("of %s is the fault and the description", (_, read, fault, [format, ...path]) => {
  const reason = refused(read)
  expect(reason).toMatch(fault)
  expect(reason).toContain(`. ${describedIn(format!, ...path)}`)
})

it.each([
  ["no system", `caller = "192.0.2.20"\n`, /^caller: of the short form, which states system too$/],
  ["a target", `${LANE}[target.caller]\nhost = "192.0.2.20"\n`, /^system: of the short form, which \[target\] stands in place of/]
])("of a key of the short form beside %s says so", (_, text, fault) => {
  expect(refused(Lane.parse("lab.toml", text))).toMatch(fault)
})

it("of a key that is none is the fault alone", () => {
  expect(refused(Lane.parse("lab.toml", `${LANE}[sip]\nlifecycl = "standing"\n`))).toBe("sip.lifecycl: not a key of this file")
})
