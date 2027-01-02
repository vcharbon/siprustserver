/** The line a report's links come with where no site answers at their address. */
import { siteSilent } from "@sip/cli/site-silent"
import * as Effect from "effect/Effect"
import { createServer, type Server } from "node:http"
import type { AddressInfo } from "node:net"
import { afterEach, expect, it } from "vitest"

let server: Server | undefined
afterEach(() => {
  server?.closeAllConnections()
  server?.close()
})

/** A server on a port of its own answering `/api/config` with `status`, nothing at all where none is given; its address. */
const serving = async (status?: number): Promise<string> => {
  const made = createServer((request, response) => {
    if (status !== undefined) response.writeHead(request.url === "/api/config" ? status : 404).end("{}")
  })
  server = made
  await new Promise<void>((listening) => made.listen(0, "127.0.0.1", listening))
  return `http://127.0.0.1:${(made.address() as AddressInfo).port}`
}

it("says nothing where a site answers, nor of links that name none", async () => {
  expect(await Effect.runPromise(siteSilent(await serving(200)))).toBeUndefined()
  expect(await Effect.runPromise(siteSilent(""))).toBeUndefined()
})

it("names the address where nothing listens, and where what listens is no site", async () => {
  const silent = "http://127.0.0.1:1"
  expect(await Effect.runPromise(siteSilent(silent))).toContain(`no site answers at ${silent}`)
  const other = await serving(404)
  expect(await Effect.runPromise(siteSilent(other))).toContain(`no site answers at ${other}`)
})

it("tells a server too slow to answer apart from none", async () => {
  const slow = await serving()
  const said = await Effect.runPromise(siteSilent(slow))
  expect(said).toContain(`the site at ${slow}, which the links name, did not answer within 1 s`)
  expect(said).not.toContain("no site answers")
})
