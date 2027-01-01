/**
 * The base's hosted lane: the upstream B2BUA runner (`b2bua-runner`) as the
 * system under test, on the real clock, its cells run by the plain replay
 * binary's batch process (`pivot-replay batch`), each call's b-leg pinned to
 * its cell's egress by the dial (`pivot-replay` `plain_hosted.rs`). The lane
 * serves no backend (`[backend] mode = "none"`): the runner decides each
 * route itself.
 *
 * A `managed` lane has one runner per batch on its ingress, its element's
 * caller side; a `standing` one a system the base neither starts nor stops.
 * Either may name a `b2bua-runner` part ({@link RUNNER_PART}): where the
 * system publishes its metrics (the batch's end reads its active calls
 * there) and where its operator routes listen. Naming none, no cell has a
 * `cleanup` line. What the lane's file makes its calls likely to fail on, the
 * base says, and places them (`lane-suspicions.ts`).
 *
 * An element whose `called_side` differs from its `caller_side` takes SIP
 * from each side at an address of its own (two-sided). The base hands its
 * runner the caller side alone: such a runner binds its called side from
 * its own configuration. Each called party's requests go to the called side
 * (`pivot-replay` `lanes/sides.rs`), and each request the runner sends a
 * party must come from its side's address and port, or the cell fails
 * (`lanes/sources.rs`); a system that routes each call itself sends from any.
 * A two-sided element is refused on an unspecified side and with a
 * `sip-capture` part.
 *
 * Each file the base has a runner it stands write is a
 * part of its own, `{ file }`, which a plug-in reading that file needs, so a
 * lane naming none never wires it; on a standing lane the base writes none:
 *
 * - `runner-log` ({@link LOG_PART}): the file the runner's output is
 *   appended to, where a collector reading the system's log reads it; a
 *   stamped file under the batch's directory where the lane names none.
 * - `runner-pid` ({@link PID_PART}): the file naming the runner's pid while
 *   it runs, where an operation acting on the runner finds it.
 * - `sip-capture` ({@link CAPTURE_PART}): the runner appends each SIP
 *   datagram to it (`B2BUA_CAPTURE`), started afresh as the runner stands,
 *   where a collector cutting the capture reads it; refused on an
 *   unspecified ingress.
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
import { mkdirSync, rmSync } from "node:fs"
import { isIPv4, isIPv6 } from "node:net"
import * as path from "node:path"
import { suspicionsOf, unheard, warningOf } from "./lane-suspicions.ts"
import { RUNNER_PART } from "./runner-part.ts"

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

/** A loopback port the OS places, where the lane states none: nothing reads it. */
const UNREAD = "127.0.0.1:0"
export interface RunnerPart extends Schema.Schema.Type<typeof RunnerPart> {}

/** The `b2bua-runner` part `lane` names, none where it names none, or why it does not read. */
export const runnerPartOf = (lane: LaneView.Hosted): Result.Result<RunnerPart | undefined, string> => {
  const part = lane.loaded.parts.get(RUNNER_PART)
  return part === undefined ? Result.succeed(undefined) : Result.mapError(
    Schema.decodeUnknownResult(RunnerPart)(part.value),
    (issue) => `${lane.id}: its ${RUNNER_PART} part ${part.file}: ${String(issue)}`
  )
}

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

/** The part of `kind` `lane` names, a file its runner writes; none where it names none or is standing, or why it does not read. */
const filePartOf = (lane: LaneView.Hosted, kind: string): Result.Result<FilePart | undefined, string> => {
  const part = lane.loaded.parts.get(kind)
  if (part === undefined || lane.sip.lifecycle !== "managed") return Result.succeed(undefined)
  return Result.mapError(
    Schema.decodeUnknownResult(FilePart)(part.value),
    (issue) => `${lane.id}: its ${kind} part ${part.file}: ${String(issue)}`
  )
}

/** The `runner-log` part `lane` names, none where it names none, or why the base cannot set it. */
export const logPartOf = (lane: LaneView.Hosted) => filePartOf(lane, LOG_PART)

/** The `runner-pid` part `lane` names, none where it names none, or why the base cannot set it. */
export const pidPartOf = (lane: LaneView.Hosted) => filePartOf(lane, PID_PART)

/**
 * The `sip-capture` part `lane` names, none where it names none, or why the
 * base cannot capture it: as {@link filePartOf}, and refused on an
 * unspecified ingress, which the runner refuses to capture on (each
 * datagram states the runner's own address).
 */
export const capturePartOf = (lane: LaneView.Hosted): Result.Result<FilePart | undefined, string> =>
  Result.flatMap(filePartOf(lane, CAPTURE_PART), (part) =>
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
export const cdrPartOf = (lane: LaneView.Hosted) => filePartOf(lane, CDR_PART)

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
 * Why the base cannot host `lane`, or null: it serves no backend, the runner
 * it starts speaks UDP alone, a pin states no address to dial a called end on connections from, a part does not read, or a runner taking each side at an address of its own cannot give
 * what it asks ({@link twoSidedRefusalOf}).
 */
export const hostedRefusalOf = (lane: LaneView.Hosted): string | null => {
  if (lane.backendMode !== "none") {
    return `${lane.id}: the base serves no backend to its B2BUA runner, which routes each call itself: state [backend] mode = "none"`
  }
  if (lane.sip.lifecycle === "managed" && lane.sip.over !== undefined) {
    return `${lane.id}: the runner the base starts takes SIP over UDP alone: start a system that takes TCP or TLS yourself, and state managed = false`
  }
  const part = lane.loaded.parts.get(RUNNER_PART)
  const called = LaneView.calledSideApart(lane.chain)
  const over = lane.sip.over
  const isOffPin = called !== undefined && (hostOf(called) !== hostOf(lane.sip.ingress) || over?.caller?.transport === over?.called?.transport)
  if (over?.called !== undefined && part !== undefined && isOffPin) {
    return `${lane.id}: its ${RUNNER_PART} part ${part.file} has each call pinned to the called party, on ${over.called.transport.toUpperCase()}: ` +
      `the runner dials it from the address it took the call at, ${lane.sip.ingress}, and its called side is ${called}. ` +
      `Route the calls to the called end in the runner's own configuration and name no ${RUNNER_PART} part, or state both sides at one IP address, each end on a transport of its own`
  }
  const apart = called === undefined ? null : twoSidedRefusalOf(lane, called)
  if (apart !== null) return apart
  const parts: ReadonlyArray<Result.Result<unknown, string>> = [
    runnerPartOf(lane),
    logPartOf(lane),
    pidPartOf(lane),
    capturePartOf(lane),
    cdrPartOf(lane)
  ]
  for (const part of parts) if (Result.isFailure(part)) return part.failure
  return null
}

/** What to say where nothing takes SIP at an address `lane`'s system is stated at; none where something does, or it is another host's over UDP. */
export const unboundWarning = (lane: LaneView.Hosted): Effect.Effect<string | undefined> =>
  Effect.map(unheard(lane), (said) => (said.length === 0 ? undefined : said.map((one) => warningOf(lane.id, one)).join("\n")))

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
export const runnerEnvOf = (lane: LaneView.Hosted, part: RunnerPart | undefined): Readonly<Record<string, string>> => {
  const capture = Result.getOrUndefined(capturePartOf(lane))
  const cdr = Result.getOrUndefined(cdrPartOf(lane))
  return {
    B2BUA_MODE: "standalone",
    B2BUA_LISTEN: lane.sip.ingress,
    B2BUA_ADVERTISE: lane.sip.ingress,
    B2BUA_METRICS: part?.metrics ?? UNREAD,
    B2BUA_ADMIN: part?.admin ?? UNREAD,
    ...(capture === undefined ? {} : { B2BUA_CAPTURE: capture.file }),
    ...(cdr === undefined ? {} : { B2BUA_CDR_FILE: cdr.file })
  }
}

/** The variables of `env` naming a file the runner writes, whose directories the base makes before it stands it. */
const WRITTEN = ["B2BUA_CAPTURE", "B2BUA_CDR_FILE"] as const

const partOrFail = (lane: LaneView.Hosted) =>
  Effect.fromResult(Result.mapError(runnerPartOf(lane), (why) => new Error(why)))

/**
 * How the base stands the runner of a managed lane, the binary at `runner`.
 * Its packet capture starts afresh at each stand, which the lane is held for,
 * and never while a system writes it; a runner stood again within a stand
 * appends a section to it.
 */
export const sutPackOf = (runner: string): Sut.SutPack<LaneView.View, never> => ({
  worker: "b2bua-runner",
  metricsOf: (lane) => Result.getOrUndefined(runnerPartOf(lane))?.metrics,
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
      const capture = env["B2BUA_CAPTURE"]
      if (capture !== undefined) yield* Effect.try(() => rmSync(capture, { force: true }))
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
 * addresses the batch's one multiplexer binds for every cell, with the
 * lane's `parties` over TCP or TLS; none on any other lane, whose cells each
 * bind their own endpoints.
 */
export const correlationOf = (lane: LaneView.Hosted) => {
  const correlation = lane.loaded.lane.correlation
  const parties = LaneView.partiesOf(lane)
  return correlation === undefined || lane.sip.called.kind !== "fixed"
    ? {}
    : { correlation: { ...correlation, addresses: lane.sip.called.addresses }, ...(parties.length === 0 ? {} : { parties }) }
}

/** How long the batch process of a lane with parties on connections has to be ready: what it waits for them to open, 30 s, and its margin. */
const CONNECTED_WITHIN_MS = 40_000

/**
 * The plain replay binary at `replay` as `lane`'s batch process, its scratch
 * under `under`; resolves once it printed its ready line, the connections of
 * the lane's parties open. One that never does fails with what the lane is
 * suspected of beside its own reason.
 */
export const standBatch = (replay: string, lane: LaneView.Hosted, under: string) =>
  Effect.gen(function*() {
    const part = yield* partOrFail(lane)
    const fs = yield* FileSystem.FileSystem
    yield* fs.makeDirectory(under, { recursive: true })
    const workDir = yield* fs.makeTempDirectory({ directory: under, prefix: "batch-" })
    const specPath = path.join(workDir, "batch-spec.json")
    yield* fs.writeFileString(specPath, JSON.stringify(Batch.batchSpec(lane, { ...wiringOf(part), ...correlationOf(lane) }, workDir, undefined), null, 2) + "\n")
    const child = yield* Effect.sync(() => spawn(replay, ["batch", specPath], Batch.SPAWNED))
    const attached = Batch.attach(child, lane.id, {
      endWithin: END_WITHIN_MS,
      servedLine: () => "no backend served",
      ...(LaneView.partiesOf(lane).length === 0 ? {} : { readyWithin: CONNECTED_WITHIN_MS })
    })
    yield* attached.ready.pipe(
      Effect.catch((error) => Effect.flatMap(suspicionsOf(lane), (said) => Effect.fail(new Error([error.message, ...said].join("; ")))))
    )
    return attached.host
  })

/**
 * The runner of a managed `lane` stood for a batch, logging where its part
 * says or under `under`, or a standing lane's system attached to as found;
 * either way what the lane is suspected of is said and the calls are placed.
 */
export const standSut = (runner: string, lane: LaneView.Hosted, under: string, variables?: Readonly<Record<string, string>>) =>
  Effect.flatMap(Sut.stand(sutPackOf(runner), lane, under, variables), (sut) =>
    Effect.map(suspicionsOf(lane), (suspicions) => {
      for (const one of suspicions) console.warn(warningOf(lane.id, one))
      return sut === undefined ? undefined : { ...sut, suspicions }
    }))

export * as BaseHostedLane from "./base-hosted-lane.ts"
