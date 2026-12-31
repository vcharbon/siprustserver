/**
 * Where a lane's system sends the calls the generator draws (`callfuzz-loadgen`,
 * docs/testing/callfuzz.md), the lane file's `[fuzz]` table (ADR-0060 appendix
 * §11), on a lane on the real clock:
 *
 * - `called`: the address the system sends them to. The generator listens
 *   there as the called party.
 * - `caller`, `transfer`: where it binds the caller and the party a call is
 *   transferred to; absent, the port before `called` and the port after. For a
 *   system that tells its peers by the address a request comes from.
 *   The host of each of the three is an IP address, an IPv6 one bracketed: the
 *   generator resolves no name.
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
import { isIP, isIPv6 } from "node:net"
import { HostPort, hostOf, MAX_PORT, portOf } from "./host-port.js"
import { Text } from "./manifest-file.js"

/** What the generator tells its calls apart by. */
export const MATCHES = ["to-user", "header", "call-id"] as const

/** The `[fuzz]` table as a lane file states it. */
export const Table = Schema.Struct({
  called: HostPort,
  caller: Schema.optionalKey(HostPort),
  transfer: Schema.optionalKey(HostPort),
  match: Schema.Literals(MATCHES),
  header: Schema.optionalKey(Text),
  extract: Schema.optionalKey(Text),
  black_box: Schema.optionalKey(Schema.Boolean),
  cells: Schema.optionalKey(Text),
  rates: Schema.optionalKey(Schema.Array(Text))
})
export interface Table extends Schema.Schema.Type<typeof Table> {}

/** `address` in its one spelling, on the port `port` where given: its port without leading zeros, an IPv6 host compressed. */
const spelled = (address: string, port = portOf(address)): string => {
  const host = hostOf(address)
  return `${isIPv6(host) ? new URL(`http://[${host}]`).hostname : host}:${port}`
}

/** Where the generator binds each party of its calls. */
export interface Parties {
  readonly caller: string
  readonly called: string
  readonly transfer: string
}

/** The addresses the generator binds on the lane: those the table states, a neighbour port of `called` for each other one; an address has one spelling, whatever the file's. */
export const partiesOf = ({ called, caller, transfer }: Pick<Table, "called" | "caller" | "transfer">): Parties => {
  const port = portOf(called)
  return {
    caller: caller === undefined ? spelled(called, port - 1) : spelled(caller),
    called: spelled(called),
    transfer: transfer === undefined ? spelled(called, port + 1) : spelled(transfer)
  }
}

/** {@link partiesOf} as a list. */
export const addressesOf = (table: Pick<Table, "called" | "caller" | "transfer">): ReadonlyArray<string> => {
  const { called, caller, transfer } = partiesOf(table)
  return [caller, called, transfer]
}

/** Why `table` does not hold, or `undefined`. */
export const meaningOf = (table: Table): string | undefined => {
  const { called, caller, extract, header, match, transfer } = table
  const named = [called, caller, transfer].find((one) => one !== undefined && isIP(hostOf(one)) === 0)
  if (named !== undefined) return `fuzz: ${named}: the generator resolves no name: state an IP address`
  const port = portOf(called)
  if (caller === undefined && port < 2) return `fuzz.called: ${called}: the generator binds the port before too, as the caller, where fuzz.caller states none`
  if (transfer === undefined && port >= MAX_PORT) return `fuzz.called: ${called}: the generator binds the port after too, as the transfer target, where fuzz.transfer states none`
  const addresses = addressesOf(table)
  const unplaced = addresses.find((one) => portOf(one) === 0)
  if (unplaced !== undefined) return `fuzz: ${unplaced}: each of the caller, the called party and the transfer target binds a port the file states`
  const twice = addresses.find((one, position) => addresses.indexOf(one) !== position)
  if (twice !== undefined) return `fuzz: ${twice} stands for two of the caller, the called party and the transfer target: each binds its own`
  if ((match === "header") !== (header !== undefined)) return `fuzz.header: the header's name, stated with match = "header" alone`
  if ((match === "call-id") !== (extract !== undefined)) return `fuzz.extract: the pattern over the Call-ID, stated with match = "call-id" alone`
  return undefined
}

export * as LaneFuzz from "./lane-fuzz.js"
