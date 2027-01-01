/**
 * What a message the author states is written with: the values of the run as
 * variables, and the `sip` template that writes a datagram of any bytes with
 * them. A variable is put in a text or a template as `${…}` of the language;
 * the run resolves it when the message leaves,
 * so none is ever spelled by hand.
 */
import { Tokens } from "@sip/contracts"

/** A value the run knows only when the message reading it leaves. */
export class Variable {
  constructor(private readonly accessor: Tokens.AccessorValue) {}

  /** The accessor a document holds. */
  toString(): string {
    return Tokens.accessorToken(this.accessor)
  }
}

/** The values of a leg, as they stand when a message reading them leaves. */
export interface LegVariables {
  readonly callId: Variable
  /** The tag of the leg's own party. */
  readonly localTag: Variable
  /** The tag the system gave the dialog, once it gave one. */
  readonly remoteTag: Variable
  /** The URI the system's Contact stated: where a request in the dialog goes. */
  readonly remoteTarget: Variable
  /** The dialog's route set, as the value of one Route. */
  readonly routeSet: Variable
  /** The CSeq number the leg's next request takes; refused while several early dialogs of the leg ring. */
  readonly nextCseq: Variable
  /** The party's own `host:port`. */
  readonly address: Variable
  /** The system's `host:port`. */
  readonly system: Variable
}

/** The values of a message sent or received, for a later one. */
export interface StepVariables {
  /** The branch of its top Via: a CANCEL, and the ACK of a refusal, carry their INVITE's (RFC 3261 §9.1, §17.1.1.3). */
  readonly branch: Variable
  readonly cseq: Variable
  /** The value of the first row of its header `name`: a message with several Via rows is answered with an ordinary `send`. */
  readonly header: (name: string) => Variable
}

/** The values of the very message being stated. */
export interface OwnVariables {
  /** A branch no other message of the run has. */
  readonly branch: Variable
  /** The length of its body, in bytes. */
  readonly bodyLength: Variable
}

/** The values of the datagram being written whole. */
export interface RawVariables extends OwnVariables {
  /**
   * The headers the lane adds to this message where the stack writes it, each a whole line with
   * its end: put at the start of a line of the header block. Nothing where the lane adds none.
   */
  readonly laneHeaders: Variable
}

export const legVariables = (leg: string): LegVariables => {
  const of = (field: Tokens.LegField) => new Variable({ _tag: "leg", leg, field })
  return {
    callId: of("call-id"),
    localTag: of("local-tag"),
    remoteTag: of("remote-tag"),
    remoteTarget: of("remote-target"),
    routeSet: of("route-set"),
    nextCseq: of("cseq.next"),
    address: of("local-hostport"),
    system: of("remote-hostport")
  }
}

const stepVariable = (step: string, field: Tokens.StepField): Variable => new Variable({ _tag: "step", step, field })

export const stepVariables = (step: string): StepVariables => ({
  branch: stepVariable(step, { _tag: "via-branch" }),
  cseq: stepVariable(step, { _tag: "cseq" }),
  header: (name) => stepVariable(step, { _tag: "header", name })
})

export const ownVariables = (step: string): OwnVariables => ({
  branch: stepVariable(step, { _tag: "via-branch" }),
  bodyLength: stepVariable(step, { _tag: "body-length" })
})

export const rawVariables = (step: string): RawVariables => ({
  ...ownVariables(step),
  laneHeaders: stepVariable(step, { _tag: "lane-headers" })
})

/** `values` as bytes of a datagram, for those no text holds: a zero, a lone LF, what is no UTF-8. */
export const bytes = (...values: ReadonlyArray<number>): Uint8Array => Uint8Array.from(values)

/** `text`, a character a byte, as a raw resource stores it: a `${` of the author's own opens no variable. */
const literal = (text: string): string => text.replaceAll("${", "${$}{")

const encoder = new TextEncoder()

/** `bytes` as a text of a character each, and back. */
const latin = (bytes: Uint8Array): string => Array.from(bytes, (byte) => String.fromCharCode(byte)).join("")
const ofLatin = (text: string): Uint8Array => Uint8Array.from(text, (character) => character.charCodeAt(0))

/** A template's text as its source shows it, but the backslash that keeps a backtick or a `${` in it. */
const shown = (raw: string): string => raw.replace(/\\(?=`|\$\{)/g, "").replaceAll("\n", "\r\n")

/**
 * The datagram a template writes, exactly as its source reads: UTF-8, each
 * line end of the template a CRLF (RFC 3261 §7), a backslash a backslash but
 * before a backtick or a `${`, the run's variables resolved when it leaves, a
 * text, a number or {@link bytes} put in as it is. The first line follows the
 * opening backtick, and the empty line that ends the header block is written.
 */
export const sip = (template: TemplateStringsArray, ...values: ReadonlyArray<Variable | Uint8Array | string | number>): Uint8Array => {
  let datagram = ""
  let stated = ""
  for (const [at, raw] of template.raw.entries()) {
    stated += latin(encoder.encode(shown(raw)))
    const value = values[at]
    if (value instanceof Variable) {
      datagram += literal(stated) + latin(encoder.encode(value.toString()))
      stated = ""
    } else if (value !== undefined) {
      stated += latin(value instanceof Uint8Array ? value : encoder.encode(String(value)))
    }
  }
  return ofLatin(datagram + literal(stated))
}
