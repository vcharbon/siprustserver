/**
 * What a `sip` template shows is what the run sends, whatever its text and its values hold: the
 * template is source code the engine reads, and the datagram is read back by the rule a raw
 * resource is resolved with (`docs/PCAP2TEST_PIVOT_V3.md` §11).
 */
import * as FastCheck from "effect/testing/FastCheck"
import { expect, it } from "vitest"
import { CallFlow, sip } from "../src/index.js"

type Value = Parameters<typeof sip>[1]

const CALL_ID = "a84b4c76e66710"
const variable = new CallFlow().leg("A").callId

const latin = (bytes: Uint8Array): string => String.fromCharCode(...bytes)
const utf8 = (text: string): string => latin(new TextEncoder().encode(text))

/** The datagram the run sends of a raw resource: `${$}` is a `$`, any other `${…}` an accessor. */
const sentOf = (resource: string): string => {
  const at = resource.indexOf("${")
  if (at < 0) return resource
  const end = resource.indexOf("}", at)
  const accessor = resource.slice(at + 2, end)
  expect(["$", "leg:A.call-id"]).toContain(accessor)
  return resource.slice(0, at) + (accessor === "$" ? "$" : CALL_ID) + sentOf(resource.slice(end + 1))
}

/** `text` as its author types it in a template. */
const typed = (text: string): string => text.replace(/`|\$\{/g, "\\$&")

/** A template ends, or opens a value, at a backslash's next character: such a text is put in as a value. */
const typable = (text: string): boolean => !/\\(`|\$\{|$)/.test(text)

const written = FastCheck.array(
  FastCheck.constantFrom("$", "{", "}", "\\", "`", "\"", "\n", "r", "u", "x", "é", "€", "${", "${$}", "${leg:A.call-id}", "\\$"),
  { maxLength: 6 }
).map((parts) => parts.join(""))

const value: FastCheck.Arbitrary<Value> = FastCheck.oneof(
  written,
  FastCheck.integer(),
  FastCheck.array(FastCheck.constantFrom(0, 0x0a, 0x24, 0x7b, 0x7d, 0xff), { maxLength: 4 }).map((held) => Uint8Array.from(held)),
  FastCheck.constant(variable)
)

const sentAs = (put: Value): string => {
  if (put === variable) return CALL_ID
  return put instanceof Uint8Array ? latin(put) : utf8(String(put))
}

it("sends what it shows", () => {
  const pieces = FastCheck.array(FastCheck.tuple(written.filter(typable), value), { maxLength: 5 })
  FastCheck.assert(
    FastCheck.property(pieces, written.filter(typable), (before, last) => {
      const values = before.map(([, put]) => put)
      const source = before.map(([text], at) => `${typed(text)}\${values[${at}]}`).join("") + typed(last)
      const datagram = new Function("sip", "values", `return sip\`${source}\``)(sip, values) as Uint8Array
      const shown = (text: string): string => utf8(text.replaceAll("\n", "\r\n"))
      expect(sentOf(latin(datagram))).toBe(before.map(([text, put]) => shown(text) + sentAs(put)).join("") + shown(last))
    }),
    { seed: 3261, numRuns: 2000 }
  )
})
