/** What a request to the MCP server is held to before any of it is read: the bearer token. */
import { Effect } from "effect"
import { HttpRouter, HttpServerRequest, HttpServerResponse } from "effect/unstable/http"
import { createHash, timingSafeEqual } from "node:crypto"

const digestOf = (text: string): Buffer => createHash("sha256").update(text).digest()

/** Refuses every request of the routes it is provided to that does not carry `token`, naming the `file` that holds it. */
export const guard = (token: string, file: string) => {
  const expected = digestOf(token)
  const refused = (what: string) =>
    HttpServerResponse.text(`${what}: send "Authorization: Bearer <token>". The token is the content of ${file} on the machine of this site, as it was when the site started.\n`, {
      status: 401,
      headers: { "www-authenticate": "Bearer" }
    })
  return HttpRouter.middleware((app) =>
    Effect.gen(function*() {
      const request = yield* HttpServerRequest.HttpServerRequest
      const sent = /^Bearer +(\S+)$/i.exec(request.headers["authorization"] ?? "")?.[1]
      if (sent === undefined) return refused("no token")
      return timingSafeEqual(digestOf(sent), expected) ? yield* app : refused("wrong token")
    })
  )
}
