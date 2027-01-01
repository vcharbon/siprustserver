/**
 * How drawn calls (docs/testing/callfuzz.md) run on a lane, the lane file's
 * `[fuzz]` table, in the form of the lane's clock: on the real one
 * ({@link ByAddress}) its system sends the calls of the generator
 * (`callfuzz-loadgen`) to an address; on the simulated one ({@link ByProgram})
 * a program hosts the system and places them.
 *
 * A lane without the table runs no drawn call.
 */
import * as Result from "effect/Result"
import * as Schema from "effect/Schema"
import { isIP, isIPv6 } from "node:net"
import { isAbsolute } from "node:path"
import { HostPort, hostOf, MAX_PORT, portOf } from "./host-port.js"
import { decoderOf, Text } from "./manifest-file.js"

/** What the generator tells its calls apart by. */
export const MATCHES = ["to-user", "header", "call-id"] as const

/** What is drawn, on either clock. */
const DRAWN = {
  black_box: Schema.optionalKey(Schema.Boolean).annotateKey({ description: "true: only calls that no compliant system may fail are drawn. For a system that is not the reference one.", default: false }),
  cells: Schema.optionalKey(Text).annotateKey({ description: "The calls the system can pass, in the words of a draw: `end!=keepalive-unanswered`. A run that states a value of the same dimension with `=` draws that one. Every call where absent." }),
  rates: Schema.optionalKey(Schema.Array(Text)).annotateKey({ description: "The share of the calls that a part of the draw takes, where it is not the generator's own: `refer=0`." }),
  audio: Schema.optionalKey(Schema.Boolean).annotateKey({ description: "true: the parties of the calls talk, and what each heard is judged. For a system that carries media. A run that asks for the audio or refuses it holds over this.", default: false })
}

/** The `[fuzz]` table of a lane on the simulated clock. */
export const ByProgram = Schema.Struct({
  generator: Text.annotateKey({ description: "On a simulated lane, and required there: the program that hosts the system in its own process and places the calls, a command on the PATH or an absolute path." }),
  ...DRAWN
})
export interface ByProgram extends Schema.Schema.Type<typeof ByProgram> {}

/** The `[fuzz]` table of a lane on the real clock. */
export const ByAddress = Schema.Struct({
  called: HostPort.annotateKey({ description: "ip:port the system sends the drawn calls to, where the generator listens as the called party. Required where the lane's called end states a host alone; else it may be left out, for the first address of that end, with the caller at the lane's caller end." }),
  caller: Schema.optionalKey(HostPort).annotateKey({ description: "ip:port the generator places its calls from; where absent, the lane's caller end, or the port before `called`." }),
  transfer: Schema.optionalKey(HostPort).annotateKey({ description: "ip:port of the party a call is transferred to, over UDP; the port after `called` where absent." }),
  match: Schema.Literals(MATCHES).annotateKey({ description: "On a real lane, and required there: what tells the generator's calls apart in a request of the system: to-user, the user of the To; header, a header the system copies to the called side; call-id, part of the Call-ID." }),
  header: Schema.optionalKey(Text).annotateKey({ description: "The header's name; of match header, which requires it." }),
  extract: Schema.optionalKey(Text).annotateKey({ description: "A regular expression over the Call-ID whose first capture group is the caller's own; of match call-id, which requires it." }),
  ...DRAWN
})
export interface ByAddress extends Schema.Schema.Type<typeof ByAddress> {}

/** The table in either form. */
export type Table = ByAddress | ByProgram

export const isByProgram = (table: Table): table is ByProgram => "generator" in table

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
export const partiesOf = ({ called, caller, transfer }: Pick<ByAddress, "called" | "caller" | "transfer">): Parties => {
  const port = portOf(called)
  return {
    caller: caller === undefined ? spelled(called, port - 1) : spelled(caller),
    called: spelled(called),
    transfer: transfer === undefined ? spelled(called, port + 1) : spelled(transfer)
  }
}

/** {@link partiesOf} as a list. */
export const addressesOf = (table: Pick<ByAddress, "called" | "caller" | "transfer">): ReadonlyArray<string> => {
  const { called, caller, transfer } = partiesOf(table)
  return [caller, called, transfer]
}

/** Why the addresses of `table` do not hold, or `undefined`. */
const addressesRefusal = (table: ByAddress): string | undefined => {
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

const programRefusal = ({ generator }: ByProgram): string | undefined =>
  isAbsolute(generator) || !generator.includes("/") ? undefined : `fuzz.generator: ${generator}: a command on the PATH, or an absolute path`

const byAddress = decoderOf(ByAddress)
const byProgram = decoderOf(ByProgram)

/** The keys of {@link ByAddress} alone. */
const OF_AN_ADDRESS = Object.keys(ByAddress.fields).filter((key) => !(key in ByProgram.fields))

/** The table `raw` in the form of a lane on the clock `clock`, or why it is none. */
export const tableOf = (raw: Readonly<Record<string, unknown>>, clock: "real" | "simulated"): Result.Result<Table, string> => {
  const simulated = clock === "simulated"
  const foreign = Object.keys(raw).find((key) => simulated ? OF_AN_ADDRESS.includes(key) : key === "generator")
  if (foreign !== undefined) {
    return Result.fail(
      simulated
        ? `fuzz.${foreign}: a simulated lane's system runs in process, at no address: state generator, the program that places the calls`
        : "fuzz.generator: a lane on the real clock takes its calls at an address: state called and match"
    )
  }
  const read: Result.Result<Table, string> = simulated ? byProgram(raw) : byAddress(raw)
  return Result.flatMap(Result.mapError(read, (why) => `fuzz.${why}`), (table) => {
    const why = isByProgram(table) ? programRefusal(table) : addressesRefusal(table)
    return why === undefined ? Result.succeed(table) : Result.fail(why)
  })
}

export * as LaneFuzz from "./lane-fuzz.js"
