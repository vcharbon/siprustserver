/** The address a store that does not open is named by: never a part of its url's password. */
import { expect, it } from "vitest"
import { addressOf, DEFAULT_URL } from "../src/client.js"

const UNREAD = "a url that does not read"

it("names the database, the host and the port, and leaves the credentials out", () => {
  expect(addressOf("postgresql://u:SECRET@127.0.0.1:1/calls")).toBe("database calls at 127.0.0.1 port 1")
  expect(addressOf("postgresql://u:SEC%2FRET@/my%20calls")).toBe("database my calls at localhost")
  expect(addressOf(DEFAULT_URL)).toBe("database sip_store at /var/run/postgresql")
})

it.each([
  "postgresql://u:12/SECRET@127.0.0.1:1/calls",
  "postgresql://u:/SECRET@127.0.0.1:1/calls",
  "postgresql://u:12/SEC/RET",
  "postgresql://u:12/SECRET?x@127.0.0.1:1/calls",
  "postgresql://u:12?SECRET@127.0.0.1:1/calls",
  "postgresql://u:12#SECRET@127.0.0.1:1/calls",
  "postgresql:u:SECRET@127.0.0.1:1/calls"
])("does not read %s, whose credentials end its authority early", (url) => {
  expect(addressOf(url)).toBe(UNREAD)
})

it("does not read a database name no percent-decoding gives", () => {
  expect(addressOf("postgresql://127.0.0.1:1/calls%zz")).toBe(UNREAD)
})
