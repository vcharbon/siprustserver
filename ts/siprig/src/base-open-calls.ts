/** The calls the upstream B2BUA runner holds, read from its metrics. */
import * as Effect from "effect/Effect"
import * as FetchHttpClient from "effect/unstable/http/FetchHttpClient"
import * as HttpClient from "effect/unstable/http/HttpClient"

const ACTIVE = /^b2bua_active_calls(?:\{[^}]*\})? (\d+)/m

/** The active calls at `metrics` (`host:port`); undefined where it does not answer with them. */
export const openCallsAt = (metrics: string): Effect.Effect<number | undefined> =>
  HttpClient.get(`http://${metrics}/metrics`).pipe(
    Effect.flatMap((response) => response.text),
    Effect.map((text) => {
      const read = ACTIVE.exec(text)?.[1]
      return read === undefined ? undefined : Number(read)
    }),
    Effect.timeout("2 seconds"),
    Effect.orElseSucceed(() => undefined),
    Effect.provide(FetchHttpClient.layer)
  )

export * as BaseOpenCalls from "./base-open-calls.ts"
