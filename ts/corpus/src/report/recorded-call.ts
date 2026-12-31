/**
 * What a case's bundle holds of its calls, as code reads it (`@sip/rig`
 * `CallView`): the messages of each leg, what each party heard, the ladder.
 * The bundle's files are read once, when its run ends, and parsed when the
 * code asks.
 */
import * as HeaderName from "@sip/contracts/header-name"
import type { CallView, Heard, Leg, ListenerAudio as PartyAudio, Message } from "@sip/rig/call-view"
import { bodyBytes, readReplayMedia, replayedStreams } from "@sip/viewer-core/flows"
import { parseRecording, parseSip, type RecordedMessage, runDueUs, type RunRecording, stepInstants } from "@sip/viewer-core/recording"
import * as Effect from "effect/Effect"
import * as FileSystem from "effect/FileSystem"
import * as path from "node:path"
import { inspect } from "node:util"
import { type CellRecording, readCellRecording } from "./call-evidence.js"
import { pivotOf, replayLadder } from "./call-ladders.js"
import * as ListenerAudio from "./listener-audio.js"

/** A bundle's files on its calls. */
export interface Evidence extends CellRecording {
  /** Its media report; null where it holds none. */
  readonly media: unknown
  /** The files of its kept audio, absolute. */
  readonly audio: ReadonlyArray<string>
}

/** The files of the directory `dir`, absolute; none where it does not read. */
const filesOf = (dir: string) =>
  Effect.flatMap(FileSystem.FileSystem, (fs) => fs.readDirectory(dir)).pipe(
    Effect.map((names) => names.map((name) => path.resolve(dir, name))),
    Effect.orElseSucceed((): ReadonlyArray<string> => [])
  )

/** The JSON at `file`; null where it does not read. */
export const jsonAt = (file: string) =>
  Effect.flatMap(FileSystem.FileSystem, (fs) => fs.readFileString(file)).pipe(
    Effect.flatMap((text) => Effect.try(() => JSON.parse(text) as unknown)),
    Effect.orElseSucceed(() => null)
  )

/** What the bundle at `dir` holds of its calls. */
export const evidenceOf = (dir: string) =>
  Effect.map(
    Effect.all([readCellRecording(dir), jsonAt(path.join(dir, "media.json")), filesOf(path.join(dir, ListenerAudio.DIR))]),
    ([recorded, media, audio]): Evidence => ({ ...recorded, media, audio })
  )

const text = new TextDecoder()

const SDP = "application/sdp"

/** `recorded` as the code reads it. */
class CallMessage implements Message {
  readonly leg: string
  readonly direction: "sent" | "received"
  readonly at: number
  readonly method: string
  readonly raw: string
  declare readonly status?: number
  declare readonly reason?: string
  readonly #recorded: RecordedMessage

  constructor(recorded: RecordedMessage) {
    this.#recorded = recorded
    this.leg = recorded.leg
    this.direction = recorded.dir === "out" ? "sent" : "received"
    this.at = recorded.atUs / 1_000_000
    this.method = recorded.method ?? recorded.cseqMethod ?? ""
    this.raw = recorded.raw ?? ""
    if (recorded.status !== undefined) this.status = recorded.status
    if (recorded.reason !== undefined) this.reason = recorded.reason
  }

  get uri(): string | undefined {
    return parseSip(this.raw).ruri
  }

  get headerNames(): ReadonlyArray<string> {
    return [...new Set(this.#recorded.headers.map(({ name }) => name))]
  }

  headers(name: string): ReadonlyArray<string> {
    const asked = HeaderName.canonical(name)
    return this.#recorded.headers.filter((one) => HeaderName.canonical(one.name) === asked).map(({ value }) => value)
  }

  header(name: string): string | undefined {
    return this.headers(name)[0]
  }

  get #bytes(): Uint8Array {
    const { binary, body, headLength } = this.#recorded
    const bytes = bodyBytes({ raw: this.raw, binary, headLength })
    return body === undefined ? bytes : bytes.subarray(0, body.len)
  }

  get body(): string {
    return text.decode(this.#bytes)
  }

  get sdp(): string | undefined {
    const layout = this.#recorded.body
    const part = layout?.parts.find(({ contentType }) => contentType.toLowerCase().startsWith(SDP))
    if (part !== undefined) return text.decode(this.#bytes.subarray(part.offset, part.offset + part.len))
    const type = this.header("content-type") ?? ""
    return type.toLowerCase().startsWith(SDP) && this.body !== "" ? this.body : undefined
  }

  /** Its first line: `INVITE`, `200 INVITE`. */
  get title(): string {
    return titleOf(this)
  }

  [inspect.custom](): string {
    const arrow = this.direction === "sent" ? "->" : "<-"
    const reason = this.reason === undefined ? "" : ` (${this.reason})`
    return `${this.at.toFixed(3)} s ${this.leg} ${arrow} ${this.title}${reason}${this.sdp === undefined ? "" : " with SDP"}`
  }
}

/** `INVITE`, or `200 INVITE` of a response. */
export const titleOf = ({ method, status }: Pick<Message, "method" | "status">): string => (status === undefined ? method : `${status} ${method}`)

/** The legs of `recording`, the test's side of each stated by the document the case ran, else by who sent the first message. */
const legsOf = (recording: RunRecording, pivot: unknown): ReadonlyArray<Leg> => {
  const stated = new Map((pivotOf(pivot)?.legs ?? []).map(({ dir, id }) => [id, dir]))
  return [...new Set([...stated.keys(), ...recording.legs])].map((id) => {
    const messages = recording.messages.filter(({ leg }) => leg === id)
    const callId = messages.find((message) => message.callId !== undefined)?.callId
    return {
      id,
      side: (stated.get(id) ?? messages[0]?.dir) === "out" ? "caller" : "called",
      ...(callId === undefined ? {} : { callId })
    }
  })
}

const seconds = (us: number): number => Math.round(us / 1000) / 1000

/** Each stretch of audio that a party of the case heard, on the clock of its messages. */
const heardOf = (recording: RunRecording, { audio, media, pivot }: Evidence): ReadonlyArray<Heard> => {
  const report = media === null ? undefined : readReplayMedia(media, [])
  if (report === undefined) return []
  const instants = stepInstants(recording.messages)
  const heardIn = ListenerAudio.heardIn(media, audio)
  return replayedStreams(pivot, report, []).flatMap((one) => {
    const due = runDueUs(instants, one)
    if (one.outcome.kind !== "judged" || due === undefined) return []
    const { firstHeardMs, fromLeg, lastHeardMs, silencesMs = [], stream, toLeg } = one.outcome.figures
    if (toLeg === undefined || firstHeardMs === undefined || lastHeardMs === undefined) return []
    const at = (ms: number) => seconds(due + ms * 1000)
    const starts = [firstHeardMs, ...silencesMs.map(([, to]) => to)]
    const ends = [...silencesMs.map(([from]) => from), lastHeardMs]
    return starts.map((from, n) => ({ listener: toLeg, speaker: fromLeg, from: at(from), to: at(ends[n] ?? lastHeardMs), ...heardIn(toLeg, stream) }))
  })
}

/** What `evidence` holds of the calls of the case `title`. */
export class RecordedCall implements CallView {
  readonly #evidence: Evidence
  readonly #title: string
  #recording: RunRecording | undefined
  #messages: ReadonlyArray<Message> | undefined

  constructor(evidence: Evidence, title: string) {
    this.#evidence = evidence
    this.#title = title
  }

  get recording(): RunRecording {
    return this.#recording ??= parseRecording(this.#evidence.recording)
  }

  get legs(): ReadonlyArray<Leg> {
    return legsOf(this.recording, this.#evidence.pivot)
  }

  get messages(): ReadonlyArray<Message> {
    return this.#messages ??= this.recording.messages.map((message) => new CallMessage(message))
  }

  get heard(): ReadonlyArray<Heard> {
    return heardOf(this.recording, this.#evidence)
  }

  get audio(): ReadonlyArray<PartyAudio> {
    return ListenerAudio.audioOf(this.#evidence.media, this.#evidence.audio)
  }

  ladder(): string {
    return this.messages.length === 0 ? "no message was recorded" : replayLadder(this.#evidence, this.#title).join("\n")
  }
}
