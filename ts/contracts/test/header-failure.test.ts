/**
 * A failed header check as a main error states it, read back off the stored
 * row, and the groups a run's summary heads with.
 */
import { describe, expect, it } from "vitest"
import { groupLine, groups, messageOfScope, ofMainError, parse, text } from "../src/header-failure.js"

const stated = (detail: string) => ({ kind: "failure", rule: detail.split("; ")[0] ?? null, detail })

describe("messageOfScope", () => {
  it("names a response by status and method, a request by its method", () => {
    expect(messageOfScope("response:404:INVITE")).toEqual("404 to INVITE")
    expect(messageOfScope("request:BYE:in-dialog")).toEqual("BYE")
    expect(messageOfScope("request:OPTIONS")).toEqual("OPTIONS")
    expect(messageOfScope("initial-invite")).toEqual("INVITE")
    expect(messageOfScope("")).toBeNull()
  })

  it("names an INVITE inside a dialog a re-INVITE, apart from the initial INVITE", () => {
    expect(messageOfScope("request:INVITE:in-dialog")).toEqual("re-INVITE")
    expect(messageOfScope("request:INVITE")).toEqual("INVITE")
    expect(messageOfScope("response:200:INVITE")).toEqual("200 to INVITE")
  })
})

describe("a header failure's text", () => {
  it("reads back as written, with or without its message", () => {
    const lost = { name: "x-session-tag", change: "lost" as const, message: "404 to INVITE" }
    expect(text(lost)).toEqual("header lost: x-session-tag on 404 to INVITE")
    expect(parse(text(lost))).toEqual(lost)
    const added = { name: "via[1]", change: "added" as const, message: null }
    expect(parse(text(added))).toEqual(added)
    expect(parse("check-failed")).toBeUndefined()
  })

  it("is read off a main error only where the main error is a header failure", () => {
    expect(ofMainError(stated("header lost: a on BYE; header changed: b on 200 to INVITE")).map(text)).toEqual([
      "header lost: a on BYE",
      "header changed: b on 200 to INVITE"
    ])
    expect(ofMainError({ kind: "failure", rule: "check-failed", detail: "header lost: a on BYE" })).toEqual([])
    expect(ofMainError({ kind: "died", rule: "header lost: a on BYE", detail: "header lost: a on BYE" })).toEqual([])
    expect(ofMainError(null)).toEqual([])
  })

  it("reads a changed entry back without the values after it, whatever they hold", () => {
    const detail = "header changed: subject on 200 to INVITE (a; b → c (d)); header lost: x-session-tag on re-INVITE"
    expect(ofMainError({ kind: "failure", rule: "header changed: subject on 200 to INVITE", detail })).toEqual([
      { name: "subject", change: "changed", message: "200 to INVITE" },
      { name: "x-session-tag", change: "lost", message: "re-INVITE" }
    ])
    expect(parse("header changed: subject (a → b)")).toEqual({ name: "subject", change: "changed", message: null })
  })
})

describe("every change a header failure states", () => {
  it("reads back as written, a two-word change included", () => {
    for (const change of ["lost", "changed", "added", "moved", "relayed onward"] as const) {
      const failure = { name: "x-route-tag", change, message: "180 to INVITE" }
      expect(parse(text(failure as Parameters<typeof text>[0]))).toEqual(failure)
    }
  })

  it("separates the entries of a detail whatever their change", () => {
    const detail = "header moved: x-trace on CANCEL; header relayed onward: x-route-tag on 180 to INVITE"
    expect(ofMainError({ kind: "failure", rule: "header moved: x-trace on CANCEL", detail }).map(text)).toEqual([
      "header moved: x-trace on CANCEL",
      "header relayed onward: x-route-tag on 180 to INVITE"
    ])
  })
})

/** A stored header failure: its detail, and the headers the main error names. */
const naming = (detail: string, ...headers: ReadonlyArray<string>) => ({ ...stated(detail), headers })

describe("groups, one per header", () => {
  const cells = [
    { id: "c1", error: naming("header changed: subject on 200 to INVITE", "subject") },
    { id: "c2", error: naming("header lost: x-session-tag on 404 to INVITE; header changed: subject on 200 to INVITE", "x-session-tag", "subject") },
    { id: "c3", error: naming("header lost: x-session-tag on 404 to INVITE", "x-session-tag") },
    { id: "c6", error: naming("header lost: x-session-tag on 180 to INVITE", "x-session-tag") }
  ]

  it("holds every cell listing the header once, whatever its message", () => {
    const grouped = groups(cells, (cell) => cell.error)
    expect(grouped.map((group) => group.cells.map((cell) => cell.id))).toEqual([["c2", "c3", "c6"], ["c1", "c2"]])
  })
})

describe("groups", () => {
  const cells = [
    { id: "c1", error: naming("header changed: subject on 200 to INVITE", "subject") },
    { id: "c2", error: naming("header lost: x-session-tag on 404 to INVITE; header changed: subject on 200 to INVITE", "x-session-tag", "subject") },
    { id: "c3", error: naming("header lost: x-session-tag on 404 to INVITE", "x-session-tag") },
    { id: "c4", error: { kind: "died", rule: null, detail: "" } },
    { id: "c5", error: naming("header lost: x-session-tag on 404 to INVITE", "x-session-tag") },
    { id: "c6", error: naming("header lost: x-session-tag on 180 to INVITE", "x-session-tag") }
  ]

  it("counts each cell in its header's group and in each message it lists, most cells first, as many in first-seen order", () => {
    const grouped = groups(cells, (cell) => cell.error)
    expect(grouped.map((group) => [groupLine(group), group.cells.map((cell) => cell.id)])).toEqual([
      ["x-session-tag: 4 cells (lost on 404 to INVITE: 3 cells, lost on 180 to INVITE: 1 cell)", ["c2", "c3", "c5", "c6"]],
      ["subject: 2 cells (changed on 200 to INVITE: 2 cells)", ["c1", "c2"]]
    ])
  })

  it("counts a cell once in a group it lists twice", () => {
    const twice = [{ id: "c1", error: naming("header lost: x-tag on BYE; header lost: x-tag on BYE", "x-tag") }]
    expect(groups(twice, (cell) => cell.error).map(groupLine)).toEqual(["x-tag: 1 cell (lost on BYE: 1 cell)"])
  })

  it("groups a cell under the headers its main error names, an item's and a compact form's entries in the header's own group", () => {
    const named = [
      { id: "c1", error: naming("header lost: via[1] on 180 to INVITE; header lost: k on BYE", "via", "supported") },
      { id: "c2", error: naming("header lost: via on 180 to INVITE", "via") }
    ]
    expect(groups(named, (cell) => cell.error).map(groupLine)).toEqual([
      "via: 2 cells (lost on 180 to INVITE: 2 cells)",
      "supported: 1 cell (lost on BYE: 1 cell)"
    ])
  })

  it("leaves out a cell whose main error names no header", () => {
    expect(groups([{ id: "c1", error: stated("header lost: a on BYE") }], (cell) => cell.error)).toEqual([])
  })
})
