/**
 * A call as code reads it once its case ended: what a case's check is given
 * (ADR-0092 item 13), and what a result of a run holds of its calls.
 */

export interface CallView {
  readonly legs: ReadonlyArray<Leg>
  /** Every SIP message of every leg, in the order of their time. */
  readonly messages: ReadonlyArray<Message>
  /** What each party heard; empty where no audio was judged. */
  readonly heard: ReadonlyArray<Heard>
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
  /** Where the audio is kept, a WAV file of all that the listener heard in the whole call, silent elsewhere: its second 2 is second 2 of `from`, `to` and the messages. */
  readonly file?: string
  /** Why the audio kept does not hold this stretch. */
  readonly noFile?: string
}

/** A check of a case in code: one line of text for each thing wrong with the finished call, none where nothing is. */
export type CaseCheck = (call: CallView) => ReadonlyArray<string>

/** The checks of a module's cases, each by the `case` of the cells it is for: `export const checks: Checks` beside the default export. */
export type Checks = Readonly<Record<string, CaseCheck>>
