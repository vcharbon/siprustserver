/**
 * The preparer manifest and what a preparer's run reads of its output
 * (`preparer.ts`, `preparer-run.ts`): a manifest needing no part kind is
 * refused; a preparer is wired on a lane naming every part kind it needs,
 * one per lane at most; `runner.env` holds one `NAME=value` a line.
 */
import * as Result from "effect/Result"
import { describe, expect, it } from "vitest"
import type * as Lanes from "../src/lanes.js"
import * as Preparer from "../src/preparer.js"
import { variablesOf } from "../src/preparer-run.js"

const manifest = (name: string, needs: ReadonlyArray<string>) =>
  [`schema = "preparer.v1"`, `name = "${name}"`, `needs = [${needs.map((kind) => `"${kind}"`).join(", ")}]`, `[run]`, `prepare = "./prepare"`, ``]
    .join("\n")

const parsed = (name: string, needs: ReadonlyArray<string>) => Preparer.parse(`preparers/${name}/preparer.toml`, manifest(name, needs))

const defined = (name: string, needs: ReadonlyArray<string>) => ({ name, manifest: Result.getOrThrow(parsed(name, needs)) })

/** A lane naming parts of `kinds`. */
const laneNaming = (kinds: ReadonlyArray<string>) => ({ id: "edge", parts: new Map(kinds.map((kind) => [kind, {}])) }) as unknown as Lanes.Loaded

describe("a preparer", () => {
  it("is refused where it needs no part kind", () => {
    expect(Result.isFailure(parsed("none", []))).toBe(true)
    expect(Preparer.prepareMsOf(Result.getOrThrow(parsed("one", ["runner"])))).toBe(120_000)
  })

  it("is wired on a lane naming every part kind it needs, one per lane at most", () => {
    const preparers = new Map([["config", defined("config", ["runner", "log"])], ["relay", defined("relay", ["relay"])]])
    expect(Preparer.wiredOn(preparers, laneNaming(["runner", "log"]))).toEqual({ wired: preparers.get("config") })
    expect(Preparer.wiredOn(preparers, laneNaming(["runner"]))).toEqual({ wired: undefined })
    expect(Preparer.wiredOn(preparers, laneNaming(["runner", "log", "relay"]))).toEqual({
      refused: "edge: preparers config, relay are each wired on it, a lane takes one at most"
    })
  })

  it("takes a stated parameter its [params] declares a string of, and refuses any other", () => {
    const declaring = Result.getOrThrow(Preparer.parse("preparers/config/preparer.toml", [
      manifest("config", ["runner"]),
      `[params]`,
      `config = ""`,
      `retries = 2`,
      ``
    ].join("\n")))
    expect(Preparer.paramsRefusalOf(declaring, {})).toBeUndefined()
    expect(Preparer.paramsRefusalOf(declaring, { config: "generated.toml" })).toBeUndefined()
    expect(Preparer.paramsRefusalOf(declaring, { config: "generated.toml", confg: "x" })).toBe("confg: the preparer's [params] declares no confg")
    expect(Preparer.paramsRefusalOf(declaring, { retries: "3" })).toBe("retries: the preparer's [params] states a number, a stated parameter is a string")
    expect(Preparer.paramsRefusalOf(Result.getOrThrow(parsed("bare", ["runner"])), { config: "x" })).toBe("config: the preparer's [params] declares no config")
  })

  it("states the system's variables one NAME=value a line, a blank or comment line aside", () => {
    expect(variablesOf("# the system's file\nCONFIG=/a b=c\n\nLEVEL=\n")).toEqual({ variables: { CONFIG: "/a b=c", LEVEL: "" } })
    expect(variablesOf("CONFIG /a\n")).toEqual({ bad: "CONFIG /a" })
  })
})
