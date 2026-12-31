/** One evaluator in the test's process, over a workspace of its own. */
import * as Duration from "effect/Duration"
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import type { Answer } from "../src/answer.ts"
import * as Evaluator from "../src/evaluator.ts"
import type { SessionModule } from "../src/session-module.ts"

export interface Session extends Evaluator.Evaluator {
  readonly workspace: string
  /** The answer to `code`, waited for as long as it takes. */
  readonly run: (code: string) => Effect.Effect<Answer>
  /** The answer to `code` as soon as it runs. */
  readonly begin: (code: string) => Effect.Effect<Answer>
}

const scratch = (): string => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "session-")))

/** Runs `test` over a session that offers `modules` beside the general functions. */
export const inSession = <A, E>(
  test: (session: Session) => Effect.Effect<A, E>,
  options: { readonly modules?: ReadonlyArray<SessionModule>; readonly cleanUp?: Duration.Input } = {}
): Promise<A> =>
  Effect.gen(function*() {
    const workspace = yield* Effect.acquireRelease(Effect.sync(scratch), (dir) => Effect.sync(() => fs.rmSync(dir, { recursive: true })))
    const evaluator = yield* Evaluator.make({
      id: "s-test",
      directory: workspace,
      workspace,
      modules: options.modules ?? [],
      holds: () => Effect.void,
      ...(options.cleanUp === undefined ? {} : { cleanUp: options.cleanUp })
    })
    return yield* test({
      ...evaluator,
      workspace,
      run: (code) => evaluator.evaluate(code, "5 minutes"),
      begin: (code) => evaluator.evaluate(code, 0)
    })
  }).pipe(Effect.scoped, Effect.runPromise)
