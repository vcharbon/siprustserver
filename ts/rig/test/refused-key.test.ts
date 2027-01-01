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
  ["a key a manifest lacks", Collector.parse("collector.toml", COLLECTOR), /^run: Missing key\. /, ["collector.toml", "run"]]
])("of %s is the fault and the description", (_, read, fault, [format, ...path]) => {
  const reason = refused(read)
  expect(reason).toMatch(fault)
  expect(reason).toContain(`. ${describedIn(format!, ...path)}`)
})

it("of a key that is none is the fault alone", () => {
  expect(refused(Lane.parse("lab.toml", `${LANE}[sip]\nlifecycl = "standing"\n`))).toBe("sip.lifecycl: not a key of this file")
})
