/**
 * Where a lane's system sends the calls the generator draws (`callfuzz-loadgen`,
 * docs/testing/callfuzz.md), the lane file's `[fuzz]` table (ADR-0060 appendix
 * §11), on a lane on the real clock:
 *
 * - `called`: the address the system sends them to. The generator listens
 *   there as the called party, on the port before as the caller and on the one
 *   after as the party a call is transferred to.
 * - `match`: what the generator tells the calls apart by in a request of the
 *   system: `to-user`, the user of the To; `header`, the header `header`, which
 *   the system copies to the called side; `call-id`, the first group of the
 *   pattern `extract` in the Call-ID.
 * - `black_box`: only calls that no compliant system may fail are drawn. For a
 *   system that is not the reference one.
 * - `cells`: the calls its system can pass, in the words of a draw
 *   (`end!=keepalive-unanswered`). A run that keeps values of the same
 *   dimension by a `=` of its own draws those.
 * - `rates`: the share of the calls that a part of the draw takes, where its
 *   system asks for another than the generator's: `refer=0`.
 *
 * A lane without the table runs no drawn call.
 */
import * as Schema from "effect/Schema"
import { HostPort, MAX_PORT, portOf } from "./host-port.js"
import { Text } from "./manifest-file.js"

/** What the generator tells its calls apart by. */
export const MATCHES = ["to-user", "header", "call-id"] as const

/** The `[fuzz]` table as a lane file states it. */
export const Table = Schema.Struct({
  called: HostPort,
  match: Schema.Literals(MATCHES),
  header: Schema.optionalKey(Text),
  extract: Schema.optionalKey(Text),
  black_box: Schema.optionalKey(Schema.Boolean),
  cells: Schema.optionalKey(Text),
  rates: Schema.optionalKey(Schema.Array(Text))
})
export interface Table extends Schema.Schema.Type<typeof Table> {}

const at = (address: string, port: number): string => `${address.slice(0, address.lastIndexOf(":"))}:${port}`

/** The three addresses the generator binds on the lane: the caller's, the called party's, the transfer target's. */
export const addressesOf = ({ called }: Pick<Table, "called">): ReadonlyArray<string> => {
  const port = portOf(called)
  return [port - 1, port, port + 1].map((one) => at(called, one))
}

/** Why `table` does not hold, or `undefined`. */
export const meaningOf = ({ called, extract, header, match }: Table): string | undefined => {
  const port = portOf(called)
  if (port < 2 || port >= MAX_PORT) return `fuzz.called: ${called}: the generator binds the port before and the port after too`
  if ((match === "header") !== (header !== undefined)) return `fuzz.header: the header's name, stated with match = "header" alone`
  if ((match === "call-id") !== (extract !== undefined)) return `fuzz.extract: the pattern over the Call-ID, stated with match = "call-id" alone`
  return undefined
}

export * as LaneFuzz from "./lane-fuzz.js"
