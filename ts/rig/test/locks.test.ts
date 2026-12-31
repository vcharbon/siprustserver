/**
 * What a lane and its collectors lock, off the parts the lane names: every
 * address a part states whatever its field, none of a shared kind's; the
 * lock on what a part's field holds, one per value; and the manifests that
 * may not name one.
 */
import * as Result from "effect/Result"
import { describe, expect, it } from "vitest"
import * as Collector from "../src/collector.js"
import * as LockName from "../src/lock-name.js"
import * as Part from "../src/part.js"

const kind = (shared: boolean): Part.Kind =>
  Result.getOrThrow(Part.kindOf("parts/system.schema.json", { type: "object", "x-siprig": { shared } }))

describe("the addresses of a part", () => {
  const value = {
    metrics: "127.0.0.1:9161",
    operator: { listen: ["[::1]:9162", "admin.lab:9163"] },
    url: "http://127.0.0.1:9164",
    file: "/tmp/a:b",
    port: 9165
  }

  it("are its host:port strings, however deep and whatever they are called", () => {
    expect(Part.addressesOf(kind(false), value)).toEqual(["127.0.0.1:9161", "[::1]:9162", "admin.lab:9163"])
  })

  it("are none where lanes share the kind", () => {
    expect(Part.addressesOf(kind(true), value)).toEqual([])
  })
})

const manifest = (lines: string) =>
  Collector.parse("collector.toml", `schema = "collector.v1"\nname = "records"\n${lines}\n[run]\ncollect = "./run"\n`)

const partsOf = (file: unknown) => new Map([["cdr-file", { kind: "cdr-file", name: "one", file: "one.toml", value: { file } }]])

describe("a collector's locks", () => {
  it("name what the field of its part holds on the lane: one lock per value, the field's own where it holds none", () => {
    const records = Result.getOrThrow(manifest(`scope = "batch"\nneeds = ["cdr-file"]\nlocks = ["store"]\nlocks_on = ["cdr-file.file"]`))
    const long = `/${"d".repeat(300)}/records.jsonl`
    expect(Collector.locksOf(records, partsOf("/a/records.jsonl"))).toEqual(["store", LockName.onValue("/a/records.jsonl")])
    expect(LockName.onValue("/a/b.jsonl")).not.toBe(LockName.onValue("/a_b.jsonl"))
    expect(LockName.onValue(long)).toMatch(/^[\w.-]{1,100}$/)
    expect(Collector.locksOf(records, partsOf(undefined))).toEqual(["store", "cdr-file.file"])
  })

  it.each([
    ["a part it does not need", `scope = "batch"\nlocks_on = ["cdr-file.file"]`, "locks_on: cdr-file.file is a field of a part it does not need"],
    ["a cell scope", `scope = "cell"\nneeds = ["cdr-file"]\nlocks_on = ["cdr-file.file"]`, "locks_on: a cell-scope collector takes no box-wide lock"]
  ])("are refused on %s", (_name, lines, why) => {
    const refused = manifest(lines)
    expect(Result.isFailure(refused) && refused.failure.message).toContain(why)
  })
})
