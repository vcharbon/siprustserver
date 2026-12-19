/**
 * The base's hosted lane: the upstream B2BUA runner (`b2bua-runner`) as the
 * system under test, on the real clock, its cells run by the plain replay
 * binary's batch process (`pivot-replay batch`), each call's b-leg pinned to
 * its cell's egress by the dial (`pivot-replay` `plain_hosted.rs`). The lane
 * serves no backend (`[backend] mode = "none"`): the runner decides each
 * route itself.
 *
 * A `managed` lane names a `b2bua-runner` part ({@link RUNNER_PART}): where
 * the runner publishes its metrics (the batch's end reads its active calls
 * there) and where its operator routes listen; the base stands one runner
 * per batch on the lane's ingress, its element's caller side. A `standing`
 * lane's system is one the base neither starts nor stops, attached to as
 * found once something takes SIP at those of its addresses this host holds
 * ({@link standingRefusalOf}), or unprobed where its `[sip] probe` is
 * `false`. It names a `b2bua-runner` part only where its
 * system publishes those gauges: naming none, the batch's end asks the
 * system for nothing, and no cell has a `cleanup` line.
 *
 * An element whose `called_side` differs from its `caller_side` takes SIP
 * from each side at an address of its own (two-sided). The base hands its
 * runner the caller side alone: such a runner binds its called side from
 * its own configuration. Each called party's requests go to the called side
 * (`pivot-replay` `lanes/sides.rs`), and each request the runner sends a
 * party and the run records must come from its side's address and
 * port, or the cell fails (`lanes/sources.rs`): a runner sending from its
 * side's IP on another source port fails it. Once the runner is ready, the
 * base refuses the batch where nothing is bound at the called side, or where
 * the host cannot bind there to probe it ({@link calledSideRefusalOf}),
 * stopping a runner it stood; the probe tells a socket is there, not that
 * the runner holds it. A two-sided element is refused on an unspecified side
 * and with a `sip-capture` part. The base does not check which side the
 * runner sends a response from, nor the called side of a runner it stands
 * again after a death.
 *
 * Each file the base has a runner it stands write is a
 * part of its own, `{ file }`, which a managed lane alone may name, and which
 * a plug-in reading that file needs, so a lane naming none never wires it:
 *
 * - `runner-log` ({@link LOG_PART}): the file the runner's output is
 *   appended to, where a collector reading the system's log reads it; a
 *   stamped file under the batch's directory where the lane names none.
 * - `runner-pid` ({@link PID_PART}): the file naming the runner's pid while
 *   it runs, where an operation acting on the runner finds it.
 * - `sip-capture` ({@link CAPTURE_PART}): the runner appends each SIP
 *   datagram to it (`B2BUA_CAPTURE`), where a collector cutting the capture
 *   reads it; refused on an unspecified ingress.
 * - `cdr-file` ({@link CDR_PART}): the runner appends each call's record to
 *   it, a JSON line each (`B2BUA_CDR_FILE`), where a collector of the call
 *   records reads them.
 */
import * as Batch from "@sip/lab-host/replay-batch"
import * as Sut from "@sip/lab-host/replay-sut"
import { LaneView } from "@sip/rig"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as Result from "effect/Result"
import * as Schema from "effect/Schema"
import * as ChildProcess from "effect/unstable/process/ChildProcess"
import { spawn } from "node:child_process"
import { createSocket } from "node:dgram"
import { mkdirSync } from "node:fs"
import { isIPv4, isIPv6, SocketAddress } from "node:net"
import * as path from "node:path"

/** The part kind a hosted lane of the base names its runner's addresses in. */
export const RUNNER_PART = "b2bua-runner"

/** The part kind a hosted lane of the base names the file its runner's output is appended to in. */
export const LOG_PART = "runner-log"

/** The part kind a hosted lane of the base names the file naming its runner's pid in. */
export const PID_PART = "runner-pid"

/** The part kind a hosted lane of the base names the file its runner captures its SIP datagrams to in. */
export const CAPTURE_PART = "sip-capture"

/** The part kind a hosted lane of the base names the file its runner appends its call records to in. */
export const CDR_PART = "cdr-file"

/** The variable naming the B2BUA runner a managed lane stands, ahead of any other place. */
export const RUNNER_VARIABLE = "B2BUA_RUNNER_BIN"

/** How long the batch's end line may take once its cells ended: the plain batch's reap bound (10 s) and its margin. */
export const END_WITHIN_MS = 30_000

/** What the base reads of a lane's `b2bua-runner` part. */
export const RunnerPart = Schema.Struct({
  /** Where the runner publishes Prometheus text, `ip:port`. */
  metrics: Schema.String,
  /** Where the runner's operator routes listen, `ip:port`. */
  admin: Schema.String
})
export interface RunnerPart extends Schema.Schema.Type<typeof RunnerPart> {}

/** The `b2bua-runner` part `lane` names, or why the base cannot host it. */
export const runnerPartOf = (lane: LaneView.Hosted): Result.Result<RunnerPart, string> => {
  const part = lane.loaded.parts.get(RUNNER_PART)
  if (part === undefined) return Result.fail(`${lane.id}: a hosted lane of the base names a ${RUNNER_PART} part (its metrics and admin addresses)`)
  return Result.mapError(
    Schema.decodeUnknownResult(RunnerPart)(part.value),
    (issue) => `${lane.id}: its ${RUNNER_PART} part ${part.file}: ${String(issue)}`
  )
}

/**
 * The `b2bua-runner` part `lane` names, none where a standing lane names
 * none, or why the base cannot host it: {@link runnerPartOf} on a managed
 * lane and on a standing lane naming one.
 */
export const statedRunnerPartOf = (lane: LaneView.Hosted): Result.Result<RunnerPart | undefined, string> =>
  lane.sip.lifecycle === "standing" && !lane.loaded.parts.has(RUNNER_PART) ? Result.succeed(undefined) : runnerPartOf(lane)

/**
 * What the base reads of a part naming one file its runner writes: a
 * `runner-log` part's, which the runner's output is appended to; a
 * `runner-pid` part's, naming its pid while it runs; a `sip-capture` part's
 * pcapng file, which the runner appends each SIP datagram it sends and
 * receives to, a section per start; a `cdr-file` part's, which it appends
 * each call's record to, a JSON line each.
 */
export const FilePart = Schema.Struct({ file: Schema.String })
export interface FilePart extends Schema.Schema.Type<typeof FilePart> {}

/** A part naming a file the runner writes: its kind, and what the base does with it, for a refusal. */
interface FileKind {
  readonly kind: string
  readonly doing: string
}

const LOG: FileKind = { kind: LOG_PART, doing: "sets the log file only of a runner it stands" }
const PID: FileKind = { kind: PID_PART, doing: "names the pid only of a runner it stands" }
const CAPTURE: FileKind = { kind: CAPTURE_PART, doing: "captures only a runner it stands" }
const CDR: FileKind = { kind: CDR_PART, doing: "sets the record file only of a runner it stands" }

/** The part of `named`'s kind `lane` names, none where it names none, or why the base cannot set its file: the lane is standing, or the part names none. */
const filePartOf = (lane: LaneView.Hosted, named: FileKind): Result.Result<FilePart | undefined, string> => {
  const part = lane.loaded.parts.get(named.kind)
  if (part === undefined) return Result.succeed(undefined)
  if (lane.sip.lifecycle !== "managed") {
    return Result.fail(`${lane.id}: the base ${named.doing}: a standing lane names no ${named.kind} part (${part.file})`)
  }
  return Result.mapError(
    Schema.decodeUnknownResult(FilePart)(part.value),
    (issue) => `${lane.id}: its ${named.kind} part ${part.file}: ${String(issue)}`
  )
}

/** The `runner-log` part `lane` names, none where it names none, or why the base cannot set it. */
export const logPartOf = (lane: LaneView.Hosted) => filePartOf(lane, LOG)

/** The `runner-pid` part `lane` names, none where it names none, or why the base cannot set it. */
export const pidPartOf = (lane: LaneView.Hosted) => filePartOf(lane, PID)

/**
 * The `sip-capture` part `lane` names, none where it names none, or why the
 * base cannot capture it: as {@link filePartOf}, and refused on an
 * unspecified ingress, which the runner refuses to capture on (each
 * datagram states the runner's own address).
 */
export const capturePartOf = (lane: LaneView.Hosted): Result.Result<FilePart | undefined, string> =>
  Result.flatMap(filePartOf(lane, CAPTURE), (part) =>
    part !== undefined && unspecified(lane.sip.ingress)
      ? Result.fail(`${lane.id}: its ingress ${lane.sip.ingress} is unspecified: the runner captures only on a specific address, which its ${CAPTURE_PART} part needs`)
      : Result.succeed(part))

/** The host of `address` (`ip:port`, an IPv6 one bracketed), unbracketed. */
const hostOf = (address: string): string => address.slice(0, address.lastIndexOf(":")).replace(/^\[(.*)\]$/, "$1")

/** Whether `host` is the unspecified address, IPv4's or IPv6's. */
const unspecifiedHost = (host: string): boolean =>
  isIPv4(host) ? host.split(".").every((octet) => Number(octet) === 0) : isIPv6(host) && host.split(":").every((group) => /^0*$/.test(group))

/** Whether the host of `address` (`ip:port`, an IPv6 one bracketed) is the unspecified address. */
const unspecified = (address: string): boolean => unspecifiedHost(hostOf(address))

/** The `cdr-file` part `lane` names, none where it names none, or why the base cannot set it. */
export const cdrPartOf = (lane: LaneView.Hosted) => filePartOf(lane, CDR)

/**
 * Why the base cannot host `lane` as a runner taking SIP on each side at an
 * address of its own, or null: refused where either side is unspecified,
 * which names no address the runner's datagrams come from, and where it names
 * a `sip-capture` part, a file of one socket's datagrams.
 */
const twoSidedRefusalOf = (lane: LaneView.Hosted, called: string): string | null => {
  const blank = [lane.sip.ingress, called].find(unspecified)
  if (blank !== undefined) {
    return `${lane.id}: its runner takes SIP on each side at an address of its own, and ${blank} is unspecified: ` +
      "each side states the specific address its datagrams come from"
  }
  const capture = lane.loaded.parts.get(CAPTURE_PART)
  if (capture !== undefined) {
    return `${lane.id}: its runner takes SIP on each side at an address of its own, and its ${CAPTURE_PART} part ` +
      `${capture.file} captures one socket's datagrams: name none`
  }
  return null
}

/**
 * Why the base cannot host `lane`, or null: it serves no backend, reads the
 * runner's part where the lane needs or names one ({@link statedRunnerPartOf}),
 * sets the files of a runner it stands alone, and refuses what
 * a runner taking each side at an address of its own cannot give
 * ({@link twoSidedRefusalOf}).
 */
export const hostedRefusalOf = (lane: LaneView.Hosted): string | null => {
  if (lane.backendMode !== "none") {
    return `${lane.id}: the base serves no backend to its B2BUA runner, which routes each call itself: state [backend] mode = "none"`
  }
  const called = LaneView.calledSideApart(lane.chain)
  const apart = called === undefined ? null : twoSidedRefusalOf(lane, called)
  if (apart !== null) return apart
  const parts: ReadonlyArray<Result.Result<unknown, string>> = [
    statedRunnerPartOf(lane),
    logPartOf(lane),
    pidPartOf(lane),
    capturePartOf(lane),
    cdrPartOf(lane)
  ]
  for (const part of parts) if (Result.isFailure(part)) return part.failure
  return null
}

/**
 * Whether a UDP socket is bound at `address` (`ip:port`, an IPv6 one
 * bracketed) on this host: a bind there is refused as in use, a wildcard
 * bind on its port included. It tells a socket is there, not whose. Fails
 * where the bind is refused for any other reason.
 */
export const boundAt = (address: string): Effect.Effect<boolean, Error> =>
  Effect.callback<boolean, Error>((resume) => {
    const host = hostOf(address)
    const socket = createSocket(isIPv6(host) ? "udp6" : "udp4")
    socket.once("error", (error: NodeJS.ErrnoException) => {
      socket.close()
      resume(error.code === "EADDRINUSE" ? Effect.succeed(true) : Effect.fail(new Error(`a bind at ${address}: ${error.message}`)))
    })
    socket.bind(Number(address.slice(address.lastIndexOf(":") + 1)), host, () => {
      socket.close(() => resume(Effect.succeed(false)))
    })
  })

/**
 * Why the base does not drive `lane` once its runner is ready, or null: the
 * base hands a runner its caller side alone, so a runner taking SIP on each
 * side at an address of its own binds its called side from its own
 * configuration, and where nothing is bound there, no called party's SIP
 * reaches it.
 */
export const calledSideRefusalOf = (lane: LaneView.Hosted): Effect.Effect<string | null> => {
  const called = LaneView.calledSideApart(lane.chain)
  if (called === undefined) return Effect.succeed(null)
  return boundAt(called).pipe(
    Effect.map((bound) =>
      bound
        ? null
        : `${lane.id}: nothing is bound at its called side ${called} once its runner is ready: the base hands the runner ` +
          "its caller side alone, and a runner taking each side at an address of its own binds its called side from its own configuration"
    ),
    Effect.catch((error) => Effect.succeed(`${lane.id}: its called side ${called} cannot be probed once its runner is ready: ${error.message}`))
  )
}

/**
 * Whether `host` is an address of this host: a loopback or unspecified
 * address, or one the route lookup `sourceOf` answers from `host` itself, the
 * two compared as parsed addresses, whatever their spelling. A bind is no
 * answer: under `ip_nonlocal_bind` a socket binds any address. The rule of
 * `pivot-replay`'s loopback preflight (`lanes/preflight.rs` `held_here`).
 */
export const heldHere = (host: string, sourceOf: RouteLookup = routeSourceOf): Effect.Effect<boolean> => {
  if (isLoopback(host) || unspecifiedHost(host)) return Effect.succeed(true)
  return sourceOf(host).pipe(Effect.map((source) => source !== undefined && sameAddress(source, host)))
}

/** The local address the route lookup answers for a destination `host`, `undefined` where it answers none. */
export type RouteLookup = (host: string) => Effect.Effect<string | undefined>

/** The route lookup of this host: the local address of a UDP socket connected to `host`; no datagram is sent. */
const routeSourceOf: RouteLookup = (host) =>
  Effect.callback<string | undefined>((resume) => {
    const socket = createSocket(isIPv6(host) ? "udp6" : "udp4")
    let answered = false
    const answer = (source: () => string | undefined) => {
      if (answered) return
      answered = true
      let local: string | undefined
      try {
        local = source()
      } catch {
        local = undefined
      }
      socket.close(() => resume(Effect.succeed(local)))
    }
    socket.once("error", () => answer(() => undefined))
    socket.connect(DISCARD_PORT, host, (error?: Error | null) =>
      answer(() => (error === undefined || error === null ? socket.address().address : undefined)))
  })

/** The port the route lookup of {@link routeSourceOf} connects to. */
const DISCARD_PORT = 9

/**
 * Whether `a` and `b` are one IP address in two spellings: equal once each is
 * parsed into its family's canonical form. An IPv4-mapped IPv6 address and
 * its IPv4 address are of two families, so two addresses. Not an IP address,
 * either is no address held.
 */
export const sameAddress = (a: string, b: string): boolean => {
  const canonical = (address: string): string | undefined => {
    const family = isIPv4(address) ? "ipv4" : isIPv6(address) ? "ipv6" : undefined
    return family === undefined ? undefined : `${family} ${new SocketAddress({ address, family }).address}`
  }
  const left = canonical(a)
  return left !== undefined && left === canonical(b)
}

/** Whether `host` is a loopback address, IPv4's `127.0.0.0/8` or IPv6's `::1`. */
const isLoopback = (host: string): boolean =>
  isIPv4(host) ? host.split(".")[0] === "127" : isIPv6(host) && /^(0*:)*:?0*1$/.test(host)

/** How the base probes a standing lane's addresses: which are this host's ({@link heldHere}), and which of those a socket is bound at ({@link boundAt}). */
export interface StandingProbe {
  readonly heldHere: (host: string) => Effect.Effect<boolean>
  readonly boundAt: (address: string) => Effect.Effect<boolean, Error>
}

/** The probe of this host. */
export const HOST_PROBE: StandingProbe = { heldHere, boundAt }

/**
 * Why the base does not drive `lane`, a standing lane, or null: one of the
 * addresses its system takes SIP at (its ingress, and its called side where
 * apart) is this host's ({@link heldHere}) and nothing is bound there, so the
 * system is down and no call of a cell would reach it. An address of another
 * host is not probed: a system down there shows as its cells' calls timing
 * out. The refusal names the address and the lane's `[sip] up` where it
 * states one.
 */
export const standingRefusalOf = (lane: LaneView.Hosted, probe: StandingProbe = HOST_PROBE): Effect.Effect<string | null> =>
  Effect.gen(function*() {
    const called = LaneView.calledSideApart(lane.chain)
    for (const address of called === undefined ? [lane.sip.ingress] : [lane.sip.ingress, called]) {
      if (!(yield* probe.heldHere(hostOf(address)))) continue
      const bound = yield* probe.boundAt(address).pipe(Effect.orElseSucceed(() => true))
      if (bound) continue
      const up = lane.loaded.lane.sip?.up
      return `${lane.id}: nothing takes SIP at ${address}: its system is standing, and the rig starts none — ` +
        (up ?? `bring ${lane.sip.description} up`)
    }
    return null
  })

/**
 * The B2BUA runner `env` names: {@link RUNNER_VARIABLE}, else `b2bua-runner`
 * in the prebuilt binaries' directory `binDir`, else the release build in
 * `checkout`.
 */
export const runnerBinaryOf = (env: NodeJS.ProcessEnv, binDir: string | undefined, checkout: string): string => {
  const named = env[RUNNER_VARIABLE]
  if (named !== undefined && named !== "") return path.resolve(named)
  if (binDir !== undefined && binDir !== "") return path.join(path.resolve(binDir), "b2bua-runner")
  return path.join(checkout, "target", "release", "b2bua-runner")
}

/**
 * The runner's environment on `lane`: standalone at the lane's ingress, its
 * metrics and admin at the part's addresses, capturing to the file of the
 * lane's `sip-capture` part and appending its call records to the file of
 * its `cdr-file` part where it names them.
 */
export const runnerEnvOf = (lane: LaneView.Hosted, part: RunnerPart): Readonly<Record<string, string>> => {
  const capture = Result.getOrUndefined(capturePartOf(lane))
  const cdr = Result.getOrUndefined(cdrPartOf(lane))
  return {
    B2BUA_MODE: "standalone",
    B2BUA_LISTEN: lane.sip.ingress,
    B2BUA_ADVERTISE: lane.sip.ingress,
    B2BUA_METRICS: part.metrics,
    B2BUA_ADMIN: part.admin,
    ...(capture === undefined ? {} : { B2BUA_CAPTURE: capture.file }),
    ...(cdr === undefined ? {} : { B2BUA_CDR_FILE: cdr.file })
  }
}

/** The variables of `env` naming a file the runner writes, whose directories the base makes before it stands it. */
const WRITTEN = ["B2BUA_CAPTURE", "B2BUA_CDR_FILE"] as const

const partOrFail = (lane: LaneView.Hosted) =>
  Effect.fromResult(Result.mapError(runnerPartOf(lane), (why) => new Error(why)))

const statedPartOrFail = (lane: LaneView.Hosted) =>
  Effect.fromResult(Result.mapError(statedRunnerPartOf(lane), (why) => new Error(why)))

/** How the base stands the runner of a managed lane, the binary at `runner`. */
export const sutPackOf = (runner: string): Sut.SutPack<LaneView.View, never> => ({
  worker: "b2bua-runner",
  metricsOf: (lane) => Result.getOrUndefined(statedRunnerPartOf(lane))?.metrics,
  logOf: (lane) => Result.getOrUndefined(logPartOf(lane))?.file,
  pidFileOf: (lane) => Result.getOrUndefined(pidPartOf(lane))?.file,
  command: (lane, extraEnv) =>
    Effect.gen(function*() {
      const part = yield* partOrFail(lane)
      const env = runnerEnvOf(lane, part)
      for (const variable of WRITTEN) {
        const file = env[variable]
        if (file !== undefined) yield* Effect.try(() => mkdirSync(path.dirname(file), { recursive: true }))
      }
      return ChildProcess.make(runner, [], {
        env: { ...env, ...extraEnv },
        extendEnv: true,
        stdin: "ignore",
        killSignal: "SIGTERM",
        forceKillAfter: "10 seconds"
      })
    })
})

/** The batch-spec's own fields: where the batch's end reads the system's active calls, none where the lane names no runner part. */
export const wiringOf = (part: RunnerPart | undefined) => (part === undefined ? {} : { metrics: part.metrics })

/**
 * The batch-spec's `correlation` on a lane stating one (`[correlation]`):
 * its strategy and parts as the lane file states them, and the fixed called
 * addresses the batch's one multiplexer binds for every cell; none on any
 * other lane, whose cells each bind their own endpoints.
 */
export const correlationOf = (lane: LaneView.Hosted) => {
  const correlation = lane.loaded.lane.correlation
  return correlation === undefined || lane.sip.called.kind !== "fixed"
    ? {}
    : { correlation: { ...correlation, addresses: lane.sip.called.addresses } }
}

/**
 * The plain replay binary at `replay` as `lane`'s batch process, its scratch
 * under `under`; resolves once it printed its ready line.
 */
export const standBatch = (replay: string, lane: LaneView.Hosted, under: string) =>
  Effect.gen(function*() {
    const part = yield* statedPartOrFail(lane)
    const fs = yield* FileSystem.FileSystem
    yield* fs.makeDirectory(under, { recursive: true })
    const workDir = yield* fs.makeTempDirectory({ directory: under, prefix: "batch-" })
    const specPath = path.join(workDir, "batch-spec.json")
    yield* fs.writeFileString(specPath, JSON.stringify(Batch.batchSpec(lane, { ...wiringOf(part), ...correlationOf(lane) }, workDir, undefined), null, 2) + "\n")
    const child = yield* Effect.sync(() => spawn(replay, ["batch", specPath], { stdio: ["pipe", "pipe", "pipe"] }))
    const attached = Batch.attach(child, lane.id, { endWithin: END_WITHIN_MS, servedLine: () => "no backend served" })
    yield* attached.ready
    return attached.host
  })

/**
 * Whether the base probes `lane`'s standing system before any call
 * ({@link standingRefusalOf}): unless its `[sip] probe` is `false`.
 */
export const probesStanding = (lane: LaneView.Hosted): boolean => lane.loaded.lane.sip?.probe !== false

/**
 * The runner of a managed `lane` stood for a batch, logging where its part
 * says or under `under`; stopped again, and the stand failed, where the base
 * does not drive it once ready ({@link calledSideRefusalOf}). A standing
 * lane's system attached to as found, the stand failed before any call where
 * it is down ({@link standingRefusalOf}), unless the lane states it is not
 * probed ({@link probesStanding}).
 */
export const standSut = (runner: string, lane: LaneView.Hosted, under: string, variables?: Readonly<Record<string, string>>) =>
  lane.sip.lifecycle === "standing"
    ? Effect.flatMap(probesStanding(lane) ? standingRefusalOf(lane) : Effect.succeed(null), (why) =>
      why === null ? Sut.stand(sutPackOf(runner), lane, under, variables) : Effect.fail(new Error(why)))
    : Effect.flatMap(Sut.stand(sutPackOf(runner), lane, under, variables), (held) =>
      Effect.flatMap(calledSideRefusalOf(lane), (why) =>
        why === null ? Effect.succeed(held) : Effect.andThen(held?.stop ?? Effect.void, Effect.fail(new Error(why)))))

export * as BaseHostedLane from "./base-hosted-lane.ts"
