/**
 * A call as code reads it once its case ended: what a case's check is given
 * (ADR-0092), and what a result of a run holds of its calls.
 */

export interface CallView {
  readonly legs: ReadonlyArray<Leg>
  /** Every SIP message of every leg, in the order of their time. A retransmission is one more message. */
  readonly messages: ReadonlyArray<Message>
  /** What each party heard; empty where no audio was judged. */
  readonly heard: ReadonlyArray<Heard>
  /** The audio each party received, where the run keeps it; of a party in no entry of `heard` too. */
  readonly audio: ReadonlyArray<ListenerAudio>
  /** The call as a text diagram. */
  ladder(): string
}

export interface Leg {
  readonly id: string
  /** Whether the test calls the system on it, or is called. */
  readonly side: "caller" | "called"
  readonly callId?: string
}

/** A SIP message as it crossed the wire. */
export interface Message {
  readonly leg: string
  /** `sent` by the test's party of the leg, or `received` by it. */
  readonly direction: "sent" | "received"
  /** Seconds from the start of the case. */
  readonly at: number
  /** The method of a request; of a response, that of its CSeq. */
  readonly method: string
  /** The Request-URI, of a request. */
  readonly uri?: string
  /** Of a response. */
  readonly status?: number
  readonly reason?: string
  readonly headerNames: ReadonlyArray<string>
  /** The first value of a header, its name in any case or in its compact form. */
  header(name: string): string | undefined
  headers(name: string): ReadonlyArray<string>
  readonly body: string
  /** The session description, that of a multipart body too. */
  readonly sdp?: string
  /** The whole message as text. */
  readonly raw: string
}

/** One stretch in which a party heard another; a silence of over 200 ms, as of a hold, ends it, and the next one is an entry of its own. */
export interface Heard {
  /** The leg that heard. */
  readonly listener: string
  /** The leg whose audio it was. */
  readonly speaker: string
  /** Seconds from the start of the case. */
  readonly from: number
  readonly to: number
  /** The file of its listener in `audio`. */
  readonly file?: string
  /** What the file lacks of what the speaker said, and why; or why there is no file. */
  readonly lacks?: string
}

/** All the audio that one party received in the whole call. */
export interface ListenerAudio {
  readonly listener: string
  /**
   * A WAV file, silent where nothing was received: its second 2 is second 2 of `heard` and of the messages.
   * It also holds sound that no entry of `heard` has, such as music that the system plays by itself.
   * It is silent while digits are sent, also within one entry of `heard`.
   */
  readonly file?: string
  /** What was received that the file does not hold, and why, or why there is no file: a codec that the rig does not decode, for one. */
  readonly lacks: ReadonlyArray<string>
}

/**
 * A check of a case in code: one line of text for each thing wrong with the finished call, none where
 * nothing is. It runs on every lane, and never for a call that did not run. One that throws fails its
 * line. It waits for no promise, and nothing bounds its time: one that never returns holds its run.
 */
export type CaseCheck = (call: CallView) => ReadonlyArray<string>

/** The checks of a module's cases, each by the `case` of the cells it is for: `export const checks: Checks` beside the default export. */
export type Checks = Readonly<Record<string, CaseCheck>>
