/**
 * What a report says of the site its links point at where no site answers
 * there: asked once, for a second at most, never through a proxy.
 */
import * as Effect from "effect/Effect"
import * as FetchHttpClient from "effect/unstable/http/FetchHttpClient"
import * as HttpClient from "effect/unstable/http/HttpClient"
import * as HttpClientResponse from "effect/unstable/http/HttpClientResponse"

/** The line for the links under `site`, a site too slow told apart from none; undefined where one answers there, or where `site` is empty. */
export const siteSilent = (site: string): Effect.Effect<string | undefined> =>
  site === ""
    ? Effect.succeed(undefined)
    : HttpClient.get(`${site}/api/config`).pipe(
      Effect.flatMap(HttpClientResponse.filterStatusOk),
      Effect.timeout("1 second"),
      Effect.as(undefined),
      Effect.catchTag("TimeoutError", () =>
        Effect.succeed(`the site at ${site}, which the links name, did not answer within 1 s`)),
      Effect.orElseSucceed(() =>
        `no site answers at ${site}, which the links name: start one there, or open their paths on a site of the same store`
      ),
      Effect.provide(FetchHttpClient.layer)
    )
