/**
 * `${VAR}` in a part's strings: a set variable's value, a default where it is
 * unset or empty, a `$` outside the form kept, `$${` a literal `${`, a value
 * never read again; a reference to an unset or empty variable with no default,
 * and a `${` that opens neither form, refusing the value, naming the dotted key.
 */
import * as Result from "effect/Result"
import { describe, expect, it } from "vitest"
import { expandAll, expandText, reasonOf } from "../src/expand.js"

describe("a part's strings", () => {
  it("take a set variable's value, a default where it is unset or empty, and keep a bare $", () => {
    expect(expandText("a${X}b${Y:-d}c$Z", { X: "1" })).toEqual(Result.succeed("a1bdc$Z"))
    expect(expandText("${X:-d}", { X: "" })).toEqual(Result.succeed("d"))
    expect(expandText("${H:-127.0.0.1:5380} ${E:-}", {})).toEqual(Result.succeed("127.0.0.1:5380 "))
  })

  it("write a literal ${ as $${, and never read a variable's value again", () => {
    expect(expandText("$${NAME} and $${A:-b}", { NAME: "x" })).toEqual(Result.succeed("${NAME} and ${A:-b}"))
    expect(expandText("${V}", { V: "${W}", W: "w" })).toEqual(Result.succeed("${W}"))
    expect(expandText("$$X $", {})).toEqual(Result.succeed("$$X $"))
  })

  it("name the first unset or empty variable a string refers to", () => {
    expect(expandText("${A}${B}", {})).toEqual(Result.fail({ _tag: "Unset", name: "A" }))
    expect(expandText("${A}", { A: "" })).toEqual(Result.fail({ _tag: "Unset", name: "A" }))
  })

  it("refuse a ${ that opens neither ${VAR} nor ${VAR:-default}, naming where it is", () => {
    expect(expandText("${A:-${B}}", { A: "a", B: "b" })).toEqual(Result.fail({ _tag: "Malformed", at: 0 }))
    expect(expandText("x${leg:A.local-hostport}", {})).toEqual(Result.fail({ _tag: "Malformed", at: 1 }))
    expect(expandText("${A", { A: "a" })).toEqual(Result.fail({ _tag: "Malformed", at: 0 }))
    expect(expandText("${1A}", {})).toEqual(Result.fail({ _tag: "Malformed", at: 0 }))
  })

  it("expand at any depth, refused naming the dotted key and why", () => {
    expect(expandAll({ a: { b: ["${X}", 2] } }, { X: "x" })).toEqual(Result.succeed({ a: { b: ["x", 2] } }))
    const unset = expandAll({ a: { b: ["ok", "${NOPE}"] } }, {})
    expect(Result.isFailure(unset) && reasonOf(unset.failure)).toBe("a.b.1: ${NOPE} is unset or empty")
    const malformed = expandAll({ a: "${A:-${B}}" }, {})
    expect(Result.isFailure(malformed) && reasonOf(malformed.failure)).toBe(
      "a: the ${ at offset 0 opens neither ${VAR} nor ${VAR:-default}; $${ writes a literal ${"
    )
  })

  it("keep a value of a class whole, a date a TOML file states among them", () => {
    const at = new Date(0)
    const expanded = expandAll({ at, x: "${X}" }, { X: "x" })
    expect(expanded).toEqual(Result.succeed({ at, x: "x" }))
    expect(Result.isSuccess(expanded) && expanded.success.at).toBeInstanceOf(Date)
  })
})
