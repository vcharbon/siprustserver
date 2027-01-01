/**
 * The lane file, `lanes/<id>.toml` (`lane.v1`, ADR-0060 appendix §11): what
 * the base reads of one place a system under test runs. Its clock; its target
 * (`[target]`), an ordered chain of elements, each with an address per side on
 * a real lane, whether media crosses it and how a call's legs are joined
 * across it, and on a real lane where the rig's endpoints bind at the chain's
 * two ends (a simulated lane may state those addresses too, laying out each
 * cell's simulated fabric); on a real lane its SIP lifecycle (`[sip]`) and backend
 * (`[backend]`); its pacing, how its cells are told apart on fixed called
 * addresses (`[correlation]`), its
 * system's timers a case names, the failures it waives, the differences its
 * system is stated to have (`[differences]`, `lane-differences.ts`), how its
 * media is judged (`[media]`, `lane-media.ts`), how drawn calls run on it
 * (`[fuzz]`, `lane-fuzz.ts`), the checks it does not make
 * (`[not_checked]`, never the call's nor the base's own lines,
 * `Verification.ALWAYS_CHECKED`), why the site starts no replay on it
 * (`site_refusal`), its order, its tags;
 * the parts it names by kind (`[parts]`, `part.ts`); its collectors' wiring
 * (`[collectors]`, `collection.ts`) and the operations bound to the names a
 * case asks for (`[operations]`). Every other property is a part.
 *
 * A file states what its system needs said and no more: `lane-defaults.ts`
 * fills the rest, the plain form `system`, `caller`, `called` among it. A key
 * the schema does not name, or a value of the wrong shape, is refused naming
 * the file and the dotted key.
 */
import { Verification } from "@sip/contracts"
import * as Result from "effect/Result"
import * as Schema from "effect/Schema"
import { isIPv4, isIPv6 } from "node:net"
import * as Collection from "./collection.js"
import { HostPort, hostOf, portOf } from "./host-port.js"
import * as LaneDifferences from "./lane-differences.js"
import * as LaneEnd from "./lane-end.js"
import * as LaneFuzz from "./lane-fuzz.js"
import * as LaneMedia from "./lane-media.js"
import { filled } from "./lane-defaults.js"
import { decoderOf, Name, Params, type Refusal, refuse, Text, tomlOf } from "./manifest-file.js"

/** The schema version a lane file states. */
export const SCHEMA = "lane.v1"

/** The directory of the lane files under a workspace or a pack's lanes. */
export const LANES_DIR = "lanes"

/** `real`: the system runs on the wall clock; `simulated`: it runs in process on a paused clock. */
export const CLOCKS = ["real", "simulated"] as const
export type Clock = (typeof CLOCKS)[number]

/** `managed`: the base stands the system up per batch; `standing`: it is up before the run and after it. */
export const LIFECYCLES = ["managed", "standing"] as const
export type Lifecycle = (typeof LIFECYCLES)[number]

/** How the system reaches its backend: the rig serves it, relays it, or is not on its path. */
export const BACKEND_MODES = ["served", "proxied", "none"] as const
export type BackendMode = (typeof BACKEND_MODES)[number]

/** Whether `host` is the unspecified address, IPv4's or IPv6's. */
const unspecified = (host: string): boolean =>
  isIPv4(host) ? host.split(".").every((octet) => Number(octet) === 0) : isIPv6(host) && host.split(":").every((group) => /^0*$/.test(group))

const Count = Schema.Int.check(Schema.isGreaterThanOrEqualTo(1))

const Millis = Schema.Int.check(Schema.isGreaterThanOrEqualTo(0))

const Rate = Schema.Number.check(Schema.isGreaterThanOrEqualTo(0))

/** A timer's name: lower-case letters, digits and underscores, its unit its suffix (`keepalive_ms`). */
const TimerName = Schema.String.check(Schema.isPattern(/^[a-z][a-z0-9_]*$/, { title: "a timer name of lower-case letters, digits and underscores" }))

const Sip = Schema.Struct({
  lifecycle: Schema.Literals(LIFECYCLES),
  /**
   * Whether one run at a time may drive it; default true. On a real clock the
   * run then locks each address the file states, so a lane sharing one waits
   * too; a lane stating no address is locked by its name.
   */
  exclusive: Schema.optionalKey(Schema.Boolean),
  /** What brings a standing system up, said where nothing takes SIP at its address. */
  up: Schema.optionalKey(Text)
})

/**
 * How the rig joins a call's legs either side of an element: `kept`, both
 * sides' legs carry one Call-ID; `replaced`, the element gives its called
 * side's leg a Call-ID of its own.
 */
export const CALL_ID_RULES = ["kept", "replaced"] as const
export type CallIdRule = (typeof CALL_ID_RULES)[number]

/** One element of a lane's target, the chain's caller side first. */
export const Element = Schema.Struct({
  /** The element in one word, for a reader of a result. */
  name: Name,
  /** Where it takes SIP from the caller's side; stated on a real lane, and on a simulated one laying out its cells' fabric. */
  caller_side: Schema.optionalKey(HostPort),
  /** Where it takes SIP from the called side; stated on a real lane, and on a simulated one laying out its cells' fabric. */
  called_side: Schema.optionalKey(HostPort),
  /** Whether a call's media crosses it. */
  media: Schema.Boolean,
  call_id: Schema.Literals(CALL_ID_RULES)
})
export interface Element extends Schema.Schema.Type<typeof Element> {}

/** The lane's target (`[target]`): its ordered chain of elements and, on a real lane or a simulated one laying out its fabric, where the rig's endpoints bind at its two ends and what their SIP goes over (`lane-end.ts`). */
const Target = Schema.Struct({
  chain: Schema.NonEmptyArray(Element),
  caller: Schema.optionalKey(LaneEnd.End),
  called: Schema.optionalKey(LaneEnd.End)
})

/** The system's budget for one backend request: one opening a call, one following it, and the one-way transit. */
const HttpBudget = Schema.Struct({
  new_call_ms: Count,
  follow_up_ms: Count,
  transit_ms: Millis
})

const Backend = Schema.Struct({
  mode: Schema.Literals(BACKEND_MODES),
  /** Where the rig serves or relays the backend; stated unless `mode = "none"`. */
  listen: Schema.optionalKey(HostPort),
  http_budget: HttpBudget,
  /** What may hold `listen` on the box, named where the address is found taken. */
  holder: Schema.optionalKey(Text)
})

/** The most a lane takes, whatever a caller asks for. */
const Ceilings = Schema.Struct({
  cells: Schema.optionalKey(Count),
  starts_per_second: Schema.optionalKey(Rate)
})

/** How a campaign paces its cells on the lane, and the timer tolerance its system needs. */
const CampaignPacing = Schema.Struct({
  concurrency: Count,
  starts_per_second: Rate,
  timing_tolerance_ms: Millis
})

/** What a replay takes where nobody states it, the lane's ceilings, and a campaign's pace. */
const Pacing = Schema.Struct({
  concurrency: Schema.optionalKey(Count),
  batch_size: Schema.optionalKey(Count),
  starts_per_second: Schema.optionalKey(Rate),
  ceilings: Schema.optionalKey(Ceilings),
  campaign: Schema.optionalKey(CampaignPacing)
})

/**
 * How the multiplexer reads the key a leg reaching a called endpoint carries
 * (`sip-mux` `Correlation`): a header the system relays untouched, the To
 * user, the From user, the Request-URI user, or the Call-ID.
 */
export const CORRELATIONS = ["header", "to-user", "from-user", "ruri-user", "call-id"] as const
export type CorrelationStrategy = (typeof CORRELATIONS)[number]

/** The longest window a cell stays bound to its keys after its last step: 64·T1, when a retransmitting peer gives up. */
export const CORRELATION_WINDOW_MS = 32_000

/**
 * How the cells of a lane binding its called endpoints at fixed addresses
 * are told apart there (`[correlation]`): the key each leg carries, read by
 * `strategy` (`header` names the header in `name`, its value shaped by
 * `template` around `${token}`), its first capture group of `extract` where
 * stated; and the window, at most {@link CORRELATION_WINDOW_MS}, a cell
 * stays bound to its keys after its last step. Such a lane runs its cells
 * side by side on the batch's one multiplexer.
 */
const Correlation = Schema.Struct({
  strategy: Schema.Literals(CORRELATIONS),
  name: Schema.optionalKey(Text),
  template: Schema.optionalKey(Text),
  extract: Schema.optionalKey(Text),
  window_ms: Schema.optionalKey(Millis)
})
export interface Correlation extends Schema.Schema.Type<typeof Correlation> {}

/** The tags a lane treats otherwise than each tag's own default. */
const Tags = Schema.Struct({
  /** Tags whose cases this lane runs, whatever the tag's default. */
  run: Schema.optionalKey(Schema.Array(Text)),
  /** Tags whose cases this lane leaves out, whatever the tag's default. */
  exclude: Schema.optionalKey(Schema.Array(Text))
})

/**
 * The operation of the path a name runs, with parameters of the lane's own
 * over its manifest's for a case's step: `[operations.<name>]`.
 */
export const Binding = Schema.Struct({
  operation: Name,
  params: Schema.optionalKey(Params)
})
export interface Binding extends Schema.Schema.Type<typeof Binding> {}

/** A binding as a lane file states it: the operation's name alone, or a {@link Binding}. */
export const bindingOf = (bound: string | Binding): Binding => (typeof bound === "string" ? { operation: bound } : bound)

const LaneShape = Schema.Struct({
  schema: Schema.Literal(SCHEMA),
  /** The lane in one line, for a reader of a result. */
  description: Schema.optionalKey(Text),
  clock: Schema.Literals(CLOCKS),
  /** Where the lane sorts among the others, lowest first; then by id. */
  order: Schema.optionalKey(Schema.Int),
  sip: Schema.optionalKey(Sip),
  target: Schema.optionalKey(Target),
  backend: Schema.optionalKey(Backend),
  pacing: Schema.optionalKey(Pacing),
  correlation: Schema.optionalKey(Correlation),
  /** The system's own timers a case may name, each in ms. */
  timers: Schema.optionalKey(Schema.Record(TimerName, Millis)),
  /** Failures this lane waives. */
  known_bugs: Schema.optionalKey(Schema.Array(Text)),
  /** The differences its system is stated to have from the reference (`lane-differences.ts`). */
  differences: Schema.optionalKey(LaneDifferences.Table),
  /** How its shape-mode media is judged (`lane-media.ts`). */
  media: Schema.optionalKey(LaneMedia.Table),
  /** How drawn calls run on it (`lane-fuzz.ts`). */
  fuzz: Schema.optionalKey(Schema.Record(Schema.String, Schema.Unknown)),
  /** The verification lines this lane does not make, each with its reason: each reads `not-checked` and decides no cell. */
  not_checked: Schema.optionalKey(Schema.Record(Name, Text)),
  /**
   * Why the site starts no replay on this lane, where its cells need what only
   * the pack's own verbs prepare for a run; absent where the site replays on it.
   */
  site_refusal: Schema.optionalKey(Text),
  /** Per part kind, the name of the part file (`targets/<kind>/<name>.toml`). */
  parts: Schema.optionalKey(Schema.Record(Name, Name)),
  tags: Schema.optionalKey(Tags),
  collectors: Schema.optionalKey(Schema.Record(Schema.String, Schema.Unknown)),
  /** Per name a case asks for, the operation of the path it runs, its name or its {@link Binding}. */
  operations: Schema.optionalKey(Schema.Record(Name, Schema.Union([Name, Binding])))
})

/** The lane file as its author writes it, the tables read apart from the rest in it. */
export const Form = Schema.Struct({
  ...LaneShape.fields,
  fuzz: Schema.optionalKey(Schema.Union([LaneFuzz.ByAddress, LaneFuzz.ByProgram])),
  collectors: Schema.optionalKey(Collection.LaneCollectors)
})

/** A lane file as read: its `[collectors]` table read by {@link Collection.laneCollectorsOf}, its `[fuzz]` one in the form of its clock by {@link LaneFuzz.tableOf}. */
export interface LaneFile extends Omit<Schema.Schema.Type<typeof LaneShape>, "collectors" | "fuzz"> {
  readonly collectors?: Collection.LaneCollectors
  readonly fuzz?: LaneFuzz.Table
}

const decode = decoderOf(LaneShape)

/** The concurrency a lane binding its called endpoints at fixed addresses and stating no `[correlation]` takes: one cell at a time holds them. */
export const FIXED_CONCURRENCY = 1

/** Whether `target` states an address: a side of one of its elements, or where the endpoints bind at either end. */
const statesAddresses = (target: NonNullable<LaneFile["target"]>): boolean =>
  target.caller !== undefined || target.called !== undefined ||
  target.chain.some((element) => element.caller_side !== undefined || element.called_side !== undefined)

/**
 * The rules of a simulated lane's `[target]`: its element runs in process,
 * its endpoints at their document's addresses where the target states no
 * address; where it states one, each cell's simulated fabric is laid out as
 * a real lane's addresses are (an address per side of each element, both
 * ends stated, fixed called addresses distinct and bindable), each cell on
 * a fabric of its own, so any number of cells hold the fixed addresses at
 * once.
 */
const simulatedTargetOf = (target: NonNullable<LaneFile["target"]>): string | undefined =>
  statesAddresses(target) ? addressesOf(target, "simulated") : undefined

/**
 * The address rules of `target` on a lane of clock `clock`: an address per
 * side of each element, both ends stated, each as `lane-end.ts` holds it, the
 * fixed addresses of both distinct and bindable.
 */
const addressesOf = (target: NonNullable<LaneFile["target"]>, clock: Clock): string | undefined => {
  const at = target.chain.findIndex((element) => element.caller_side === undefined || element.called_side === undefined)
  if (at >= 0) return `target.chain[${at}]: a ${clock} lane's element states its caller_side and its called_side`
  if (target.caller === undefined) return `caller: a ${clock} lane states the host its callers bind at`
  if (target.called === undefined) return `called: a ${clock} lane states where its called parties bind`
  const before: Array<string> = []
  for (const [which, system] of [["called", target.chain.at(-1)!.called_side!], ["caller", target.chain[0].caller_side!]] as const) {
    const end = target[which]!
    const why = LaneEnd.meaningOf(which, end, system)
    if (why !== undefined) return why
    for (const address of end.addresses ?? []) {
      if (before.includes(address)) return `target.${which}.addresses: ${address} stands twice: each ${which} endpoint binds an address of its own`
      const unbindable = unbindableOf(which, address, target.chain)
      if (unbindable !== undefined) return `target.${which}.addresses: ${unbindable}`
      before.push(address)
    }
  }
  return undefined
}

/**
 * Why `address`, a fixed `which` address of `chain`'s lane, is none the
 * target can dial an endpoint bound at, or `undefined`: it names port 0, the
 * unspecified host, or a side of one of the chain's elements.
 */
const unbindableOf = (which: "caller" | "called", address: string, chain: ReadonlyArray<Element>): string | undefined => {
  if (portOf(address) === 0) return `${address} names port 0: a fixed ${which} address names the port its endpoint binds`
  if (unspecified(hostOf(address))) return `${address} is unspecified: a fixed ${which} address names the one host its endpoint binds and the target dials`
  for (const [i, element] of chain.entries()) {
    const side = element.caller_side === address ? "caller_side" : element.called_side === address ? "called_side" : undefined
    if (side !== undefined) return `${address} is target.chain[${i}].${side}: a ${which} endpoint binds an address apart from the target's`
  }
  return undefined
}

/**
 * The rules of a real lane's `[target]`: an address per side of each
 * element, both ends stated, fixed called addresses distinct, bindable, and
 * held by one run at a time, and by one cell at a time unless the
 * lane states a `[correlation]`; one with an end over TCP or TLS states both.
 */
const realTargetOf = (lane: LaneFile): string | undefined => {
  const target = lane.target
  if (target === undefined) return "system: a lane states the address its system takes SIP at"
  const stated = addressesOf(target, "real")
  if (stated !== undefined) return stated
  const connected = (["caller", "called"] as const).find((which) => LaneEnd.isConnected(target[which]))
  if (connected !== undefined) return onOneConnection(lane, `target.${connected} is over ${target[connected]!.transport!.toUpperCase()}`)
  const addresses: ReadonlyArray<string> = target.called?.addresses ?? []
  if (addresses.length === 0) return undefined
  if (lane.correlation !== undefined) return undefined
  const concurrency = lane.pacing?.campaign?.concurrency
  const knob = lane.pacing?.concurrency
  if (concurrency !== FIXED_CONCURRENCY || (knob !== undefined && knob !== FIXED_CONCURRENCY)) {
    return `pacing: a lane binding its called endpoints at fixed addresses runs one cell at a time: state [pacing.campaign] concurrency = ${FIXED_CONCURRENCY}`
  }
  return undefined
}

/** What `lane`, whose calls are all on the connection of one party as `why` says, lacks to tell them apart, or `undefined`. */
const onOneConnection = (lane: LaneFile, why: string): string | undefined => {
  if (lane.target?.called?.addresses === undefined) return `called: ${why}, so every call is on one connection and the called parties bind fixed addresses: state each with its port`
  return lane.correlation === undefined
    ? `correlation: ${why}, so every call is on one connection: state what tells the calls apart, [correlation] strategy = "to-user" where the system keeps the number dialled`
    : undefined
}

/**
 * Why `lane`'s `[correlation]` does not hold, or `undefined`: it states a
 * part its strategy does not read. One on a lane whose called endpoints bind
 * no fixed address is read by nothing: each cell's own addresses tell it apart.
 */
const correlationOf = (lane: LaneFile): string | undefined => {
  const correlation = lane.correlation
  if (correlation === undefined) return undefined
  const { strategy, name, template, extract, window_ms } = correlation
  if ((strategy === "header") !== (name !== undefined)) return "correlation.name: the header's name, stated with strategy header alone"
  if (template !== undefined && strategy !== "header") return "correlation.template: shapes a header's value, stated with strategy header alone"
  if (template !== undefined && !template.includes("${token}")) return "correlation.template: holds the key's place, ${token}"
  if (strategy === "call-id" && extract === undefined) return "correlation.extract: strategy call-id reads the key as the first capture group of extract over the Call-ID: state it"
  if (strategy === "to-user" && extract !== undefined) return "correlation.extract: strategy to-user reads the whole To user"
  if (window_ms !== undefined && window_ms > CORRELATION_WINDOW_MS) {
    return `correlation.window_ms: at most ${CORRELATION_WINDOW_MS}, 64·T1, when a retransmitting peer gives up`
  }
  return undefined
}

/** The rules a shape cannot state. */
const meaningOf = (lane: LaneFile): string | undefined => {
  const correlation = correlationOf(lane)
  if (correlation !== undefined) return correlation
  if (lane.clock === "simulated") {
    if (lane.sip !== undefined) return "sip: a simulated lane's system runs in process, on no SIP target"
    if (lane.backend !== undefined) return "backend: a simulated lane's backend is the registered double"
    const target = lane.target === undefined ? undefined : simulatedTargetOf(lane.target)
    if (target !== undefined) return target
  } else {
    const target = realTargetOf(lane)
    if (target !== undefined) return target
  }
  const backend = lane.backend
  if (backend !== undefined && backend.mode !== "none" && backend.listen === undefined) {
    return `backend.listen: a lane whose backend is ${backend.mode} states where the rig listens for it`
  }
  const both = (lane.tags?.run ?? []).filter((tag) => (lane.tags?.exclude ?? []).includes(tag))
  if (both.length > 0) return `tags: ${both.join(", ")} stands in both run and exclude`
  const differences = lane.differences === undefined ? undefined : LaneDifferences.meaningOf(lane.differences)
  if (differences !== undefined) return differences
  const always = Object.keys(lane.not_checked ?? {}).find((name) => Verification.ALWAYS_CHECKED.includes(name))
  if (always !== undefined) return `not_checked.${always}: every lane checks ${always}`
  return undefined
}

type Read = Omit<Schema.Schema.Type<typeof LaneShape>, "fuzz"> & Pick<LaneFile, "fuzz">

/** `raw` with its `[fuzz]` table read, or why the table does not hold (`fuzz.<key>: …`). */
const withFuzz = ({ fuzz, ...rest }: Schema.Schema.Type<typeof LaneShape>): Result.Result<Read, string> =>
  fuzz === undefined ? Result.succeed(rest) : Result.map(LaneFuzz.tableOf(fuzz, rest.clock), (table) => ({ ...rest, fuzz: table }))

/** `raw` with its `[collectors]` table read, or why the table does not hold (`collectors.<key>: …`). */
const withCollectors = (raw: Read): Result.Result<LaneFile, string> => {
  const { collectors, ...rest } = raw
  if (collectors === undefined) return Result.succeed(rest)
  return Result.mapBoth(Collection.laneCollectorsOf(collectors), {
    onFailure: (reason) => `collectors.${reason}`,
    onSuccess: (read) => ({ ...rest, collectors: read })
  })
}

/** `raw`, or why a lane on its clock has no such end ({@link LaneEnd.simulatedRefusalOf}). */
const ofItsClock = (raw: unknown): Result.Result<unknown, string> => {
  const why = LaneEnd.simulatedRefusalOf(raw)
  return why === undefined ? Result.succeed(raw) : Result.fail(why)
}

/** The lane file `file` holds as `text`, or why it is none. */
export const parse = (file: string, text: string): Result.Result<LaneFile, Refusal> => {
  const read = tomlOf(text).pipe(Result.flatMap(ofItsClock), Result.map(filled), Result.flatMap(decode), Result.flatMap(withFuzz), Result.flatMap(withCollectors))
  if (Result.isFailure(read)) return Result.fail(refuse([file], read.failure))
  const why = meaningOf(read.success)
  return why === undefined ? Result.succeed(read.success) : Result.fail(refuse([file], why))
}
