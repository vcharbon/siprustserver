/**
 * A lane's view: what its `lane.v1` file states, as {@link Lanes.load} read
 * it, typed for the code that drives the lane, before a pack reads the parts
 * it names. One lane is simulated and built in: its system under test (SUT)
 * runs in process, so its file states no SIP target, backend, pacing, timers,
 * known bugs or order. A pack declares other simulated lanes beside it, each
 * running the system its replay binary registers under the lane's id, with
 * its own timers, order and campaign pace ({@link declaredOf}). A simulated
 * lane's `[target]` may lay out each cell's simulated fabric
 * ({@link Fabric}). Every other lane is hosted: a SUT the rig reaches over SIP
 * on the wall clock.
 */
import { Check } from "@sip/contracts"
import type * as Arr from "effect/Array"
import * as Result from "effect/Result"
import * as Schema from "effect/Schema"
import { isIP } from "node:net"
import * as Lane from "./lane.js"
import * as LaneDifferences from "./lane-differences.js"
import * as LaneEnd from "./lane-end.js"
import * as LaneFuzz from "./lane-fuzz.js"
import { hostOf, portOf } from "./host-port.js"
import * as LaneMedia from "./lane-media.js"
import * as Lanes from "./lanes.js"
import { decoderOf, type Refusal, refuse } from "./manifest-file.js"

/** The SUT's timers a case names, in ms, by their lane-file name (`keepalive_ms`). */
export type Timers = Readonly<Record<string, number>>

/** The campaign tags a lane treats otherwise than each tag's own default. */
export interface TagLists {
  readonly run: ReadonlyArray<string>
  readonly exclude: ReadonlyArray<string>
}

/** A lane stating no tag list. */
export const NO_TAG_LISTS: TagLists = { run: [], exclude: [] }

/** The SUT's backend budget per request kind, and the one-way transit (`[backend.http_budget]`). */
export interface HttpBudget {
  readonly new_call_ms: number
  readonly follow_up_ms: number
  readonly transit_ms: number
}

/**
 * A lane's target as its `[target]` states it: its elements in order, the
 * caller's side first, and whether media crosses it, which it does where one
 * of its elements carries media.
 */
export interface Chain {
  readonly elements: Arr.NonEmptyReadonlyArray<Lane.Element>
  readonly media: boolean
}

/** The chain of a lane stating no `[target]`: the simulated lane's system, one element in process, which carries no media. */
export const IN_PROCESS: Chain = { elements: [{ name: "in-process", media: false, call_id: "replaced" }], media: false }

/** `elements` as a chain. */
const chainOf = (elements: Arr.NonEmptyReadonlyArray<Lane.Element>): Chain => ({
  elements,
  media: elements.some((element) => element.media)
})

/**
 * Where a hosted lane binds the endpoints at its chain's called end: each at
 * a port the OS places on `host`, or the n-th called endpoint of a case at
 * the n-th of `addresses`, fixed before the SUT starts.
 */
export type CalledEnd =
  | { readonly kind: "host"; readonly host: string }
  | { readonly kind: "fixed"; readonly addresses: Arr.NonEmptyReadonlyArray<string> }

/** A hosted lane's SUT as its file's `[sip]`, `[target]`, `[backend]`, `[pacing]` and `known_bugs` state it; `name` and `file` are the lane's. */
export interface Target {
  readonly name: string
  readonly file: string
  /** The SUT in one line, for a reader of a result: the lane's `description`, else its id. */
  readonly description: string
  /** `managed`: the rig starts the SUT per batch; `standing`: up before the run, up after it. */
  readonly lifecycle: Lane.Lifecycle
  /** Where the SUT takes SIP from the caller: its chain's first element's caller side. */
  readonly ingress: string
  /** Where the endpoints at the chain's caller end bind, each at a port the OS places unless `caller_addresses` fixes it. */
  readonly caller_host: string
  /** Of a caller end over TCP or TLS: the n-th caller endpoint of a case at the n-th. */
  readonly caller_addresses?: Arr.NonEmptyReadonlyArray<string>
  readonly called: CalledEnd
  /** How the parties of each end over TCP or TLS are connected; an end it does not name is on UDP. */
  readonly over?: { readonly caller?: LaneEnd.Connection; readonly called?: LaneEnd.Connection }
  readonly exclusive?: boolean
  readonly known_bugs?: ReadonlyArray<Check.KnownBug>
  readonly http_budget: HttpBudget
  readonly knobs?: { readonly concurrency?: number; readonly batch_size?: number; readonly starts_per_second?: number }
  readonly ceilings?: { readonly cells?: number; readonly starts_per_second?: number }
  readonly campaign?: { readonly concurrency: number; readonly starts_per_second: number; readonly timing_tolerance_ms: number }
}

/** What every lane's view holds. */
interface Common {
  readonly id: string
  /** It as {@link Lanes.load} loaded it. */
  readonly loaded: Lanes.Loaded
  readonly capabilities: ReadonlySet<string>
  /** Its target's chain of elements. */
  readonly chain: Chain
  /** Its SUT's timers. */
  readonly timers: Timers
  readonly tags: TagLists
  /** The differences its system is stated to have from the reference; absent where it states none. */
  readonly differences?: LaneDifferences.Differences
  /** The ends whose parties' media is SRTP; absent where both are RTP. */
  readonly srtp?: LaneEnd.SecuredEnds
}

/**
 * Where a simulated lane lays out each cell's fabric, as its `[target]`
 * states it: where its system takes SIP from the caller (its chain's first
 * element's caller side), and where the endpoints at either end bind.
 */
export type Fabric = Pick<Target, "ingress" | "caller_host" | "caller_addresses" | "called">

/** A simulated lane: the built-in one, or one a pack declares beside it. */
export interface Simulated extends Common {
  readonly kind: "simulated"
  /** Its own file, where the deployment states one; a declared lane's always. */
  readonly file: string | undefined
  /**
   * Whether a pack declares it beside the built-in lane: its run-spec names
   * it, and the replay binary runs the system registered under its id.
   */
  readonly declared?: true
  /** Its cells' fabric, where its `[target]` lays one out; the endpoints at their document's addresses where absent. */
  readonly fabric?: Fabric
  /** How a campaign paces its cells (`[pacing.campaign]`), where it states it. */
  readonly campaign?: Target["campaign"]
  /** Who places drawn calls on it; absent where it runs none. */
  readonly fuzz?: LaneFuzz.ByProgram
  /** Its media judged by audio, where its `[media]` table says so; absent where judged by packets. */
  readonly byAudio?: LaneMedia.ByAudio
}

/** A hosted lane, read from its file. */
export interface Hosted extends Common {
  readonly kind: "hosted"
  readonly file: string
  readonly sip: Target
  readonly backendMode: Lane.BackendMode
  /** Where the rig serves or relays the backend; absent where the mode is `none`. */
  readonly backendListen: string | undefined
  /** Where its system sends the generator's calls; absent where it runs none. */
  readonly fuzz?: LaneFuzz.ByAddress
  /** Its media judged by audio, where its `[media]` table says so; absent where judged by packets. */
  readonly byAudio?: LaneMedia.ByAudio
}

/** Any lane's view. */
export type View = Simulated | Hosted

/**
 * Where `chain`'s SUT takes SIP from the called parties, where that is
 * another address than where it takes SIP from the caller (its first
 * element's caller side); `undefined` on a SUT of one address and on a chain
 * stating no sides.
 */
export const calledSideApart = (chain: Chain): string | undefined => {
  const called = chain.elements[chain.elements.length - 1]!.called_side
  return called !== undefined && called !== chain.elements[0].caller_side ? called : undefined
}

/** {@link calledSideApart} as the source of a datagram reads: `undefined` too where it names a host by its name, or port 0. */
export const calledFromApart = (chain: Chain): string | undefined => {
  const side = calledSideApart(chain)
  return side !== undefined && isIP(hostOf(side)) !== 0 && portOf(side) !== 0 ? side : undefined
}

/** The built-in lane `id` where no file states it: simulated, naming no part. */
export const builtIn = (id: string): Lanes.Loaded => ({
  id,
  file: "built in, no file",
  lane: { schema: Lane.SCHEMA, clock: "simulated" },
  parts: new Map(),
  operations: new Map(),
  capabilities: Lanes.capabilitiesOf({ schema: Lane.SCHEMA, clock: "simulated" }, [], [])
})

/** The built-in lane `id` with no file, naming no part, its in-process SUT's timers `timers`. */
export const simulatedBuiltIn = (id: string, timers: Timers): Simulated => {
  const loaded = builtIn(id)
  return { kind: "simulated", id, file: undefined, loaded, capabilities: loaded.capabilities, chain: IN_PROCESS, timers, tags: NO_TAG_LISTS }
}

const tagListsOf = (lane: Lane.LaneFile): TagLists => ({ run: lane.tags?.run ?? [], exclude: lane.tags?.exclude ?? [] })

/** The view's `differences` key where `lane` states a `[differences]` table, else none. */
const differencesOf = (lane: Lane.LaneFile): { readonly differences?: LaneDifferences.Differences } =>
  lane.differences === undefined ? {} : { differences: LaneDifferences.differencesOf(lane.differences) }

/** The view's `srtp` key where an end of `lane` states it, else none. */
const securedOf = (lane: Lane.LaneFile): { readonly srtp?: LaneEnd.SecuredEnds } => {
  const srtp = LaneEnd.securedOf(lane.target)
  return srtp === undefined ? {} : { srtp }
}

const byProgramOf = ({ fuzz }: Lane.LaneFile): Pick<Simulated, "fuzz"> => fuzz !== undefined && LaneFuzz.isByProgram(fuzz) ? { fuzz } : {}

const byAddressOf = ({ fuzz }: Lane.LaneFile): Pick<Hosted, "fuzz"> => fuzz !== undefined && !LaneFuzz.isByProgram(fuzz) ? { fuzz } : {}

/** The keys of a lane file the built-in lane's own file may not state: its SUT is the in-process worker. */
const SIMULATED_FIXED = ["timers", "pacing", "known_bugs", "order"] as const

/**
 * The built-in lane as its own file `loaded` states it, its in-process SUT's
 * timers `timers`: refused where its clock is not simulated or it states a
 * key its in-process SUT fixes.
 */
export const simulatedOf = (loaded: Lanes.Loaded, timers: Timers): Result.Result<Simulated, Refusal> => {
  if (loaded.lane.clock !== "simulated") return Result.fail(refuse([loaded.file], `${loaded.id} is the built-in lane: its clock is simulated`))
  const fixed = SIMULATED_FIXED.find((key) => loaded.lane[key] !== undefined)
  if (fixed !== undefined) {
    return Result.fail(refuse([loaded.file], `${fixed}: ${loaded.id} is the built-in lane, its SUT the in-process worker`))
  }
  return Result.succeed({
    kind: "simulated",
    id: loaded.id,
    file: loaded.file,
    loaded,
    capabilities: loaded.capabilities,
    chain: loaded.lane.target === undefined ? IN_PROCESS : chainOf(loaded.lane.target.chain),
    timers,
    tags: tagListsOf(loaded.lane),
    ...differencesOf(loaded.lane),
    ...securedOf(loaded.lane),
    ...byProgramOf(loaded.lane),
    ...fabricOf(loaded.lane.target)
  })
}

/** The fabric `target` lays out, where it states its addresses (`lane.ts` holds it whole). */
const fabricOf = (target: Lane.LaneFile["target"]): { readonly fabric?: Fabric } => {
  const caller_side = target?.chain[0].caller_side
  const called = target?.called
  if (caller_side === undefined || target?.caller === undefined || called === undefined) return {}
  const end: CalledEnd = called.addresses === undefined ? { kind: "host", host: called.host! } : { kind: "fixed", addresses: called.addresses }
  return { fabric: { ingress: caller_side, caller_host: target.caller.host!, called: end } }
}

/** The keys of a lane file a declared simulated lane may not state: its system's failures are its own to fix, and its pace is a campaign's. */
const DECLARED_FIXED = ["known_bugs"] as const

/**
 * The simulated lane `loaded` declares beside the built-in one: its
 * system's timers its file's, its cells' fabric where its `[target]` lays
 * one out, its campaign pace where it states one. Refused where it states a
 * known bug or a pacing other than `[pacing.campaign]`.
 */
export const declaredOf = (loaded: Lanes.Loaded): Result.Result<Simulated, Refusal> => {
  const { lane, file } = loaded
  const fixed = DECLARED_FIXED.find((key) => lane[key] !== undefined)
  if (fixed !== undefined) return Result.fail(refuse([file], `${fixed}: a declared simulated lane waives no failure of its system`))
  const { campaign, ...knobs } = lane.pacing ?? {}
  const knob = Object.keys(knobs)[0]
  if (knob !== undefined) return Result.fail(refuse([file], `pacing.${knob}: a declared simulated lane states its campaign pace alone, [pacing.campaign]`))
  const byAudio = LaneMedia.byAudioOf(lane.media)
  return Result.succeed({
    kind: "simulated",
    id: loaded.id,
    file,
    declared: true,
    loaded,
    capabilities: loaded.capabilities,
    chain: lane.target === undefined ? IN_PROCESS : chainOf(lane.target.chain),
    timers: lane.timers ?? {},
    tags: tagListsOf(lane),
    ...differencesOf(lane),
    ...securedOf(lane),
    ...byProgramOf(lane),
    ...fabricOf(lane.target),
    ...(campaign === undefined ? {} : { campaign }),
    ...(byAudio === undefined ? {} : { byAudio })
  })
}

/** The `over` key of the target of a lane file at `file`, none where both its ends are on UDP. */
const overOf = (target: NonNullable<Lane.LaneFile["target"]>, file: string): Pick<Target, "over"> => {
  const caller = LaneEnd.connectionOf(target.caller!, target.chain[0].caller_side!, file)
  const called = LaneEnd.connectionOf(target.called!, target.chain.at(-1)!.called_side!, file)
  if (caller === undefined && called === undefined) return {}
  return { over: { ...(caller === undefined ? {} : { caller }), ...(called === undefined ? {} : { called }) } }
}

/** The parties of `lane` on connections, each at its fixed address; none over UDP alone. */
export const partiesOf = ({ sip: { called, caller_addresses, over } }: Pick<Hosted, "sip">): ReadonlyArray<LaneEnd.Party> => {
  const at = (addresses: ReadonlyArray<string>, connection: LaneEnd.Connection | undefined) =>
    connection === undefined ? [] : addresses.map((address) => LaneEnd.partyAt(address, connection))
  return [...at(caller_addresses ?? [], over?.caller), ...at(called.kind === "fixed" ? called.addresses : [], over?.called)]
}

/** The parties of a call drawn on `lane`, which states `fuzz`, that are on connections: each end's, where the generator binds it. A call is transferred to a party on UDP. */
export const fuzzPartiesOf = ({ sip: { over } }: Pick<Hosted, "sip">, fuzz: LaneFuzz.ByAddress): ReadonlyArray<LaneEnd.Party> => {
  const parties = LaneFuzz.partiesOf(fuzz)
  return (["caller", "called"] as const).flatMap((which) => {
    const connection = over?.[which]
    return connection === undefined ? [] : [LaneEnd.partyAt(parties[which], connection)]
  })
}

const decodeKnownBugs = decoderOf(Schema.Array(Check.KnownBug))

/** The hosted lane `loaded` states, refused where it runs on the simulated clock: a simulated lane is the built-in `simulatedId` or a declared one ({@link declaredOf}). */
export const hostedOf = (loaded: Lanes.Loaded, simulatedId: string): Result.Result<Hosted, Refusal> => {
  const { lane, file } = loaded
  if (lane.clock === "simulated") return Result.fail(refuse([file], `clock: a simulated lane is the built-in ${simulatedId} or a declared one`))
  const sip = lane.sip!
  const target = lane.target!
  const backend = lane.backend!
  const knownBugs = lane.known_bugs === undefined ? undefined : decodeKnownBugs(lane.known_bugs)
  if (knownBugs !== undefined && Result.isFailure(knownBugs)) return Result.fail(refuse([file], `known_bugs.${knownBugs.failure}`))
  const { ceilings, campaign, ...knobs } = lane.pacing ?? {}
  const addresses = target.called!.addresses
  const byAudio = LaneMedia.byAudioOf(lane.media)
  return Result.succeed({
    kind: "hosted",
    id: loaded.id,
    file,
    sip: {
      name: loaded.id,
      file,
      description: lane.description ?? loaded.id,
      lifecycle: sip.lifecycle,
      ingress: target.chain[0].caller_side!,
      caller_host: target.caller!.host ?? hostOf(target.caller!.addresses![0]),
      ...(target.caller!.addresses === undefined ? {} : { caller_addresses: target.caller!.addresses }),
      called: addresses === undefined ? { kind: "host", host: target.called!.host! } : { kind: "fixed", addresses },
      ...overOf(target, file),
      exclusive: sip.exclusive,
      known_bugs: knownBugs?.success,
      http_budget: backend.http_budget,
      knobs: lane.pacing === undefined ? undefined : knobs,
      ceilings,
      campaign
    },
    loaded,
    backendMode: backend.mode,
    backendListen: backend.listen,
    capabilities: loaded.capabilities,
    chain: chainOf(target.chain),
    timers: lane.timers ?? {},
    tags: tagListsOf(lane),
    ...differencesOf(lane),
    ...securedOf(lane),
    ...byAddressOf(lane),
    ...(byAudio === undefined ? {} : { byAudio })
  })
}
