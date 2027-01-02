/**
 * The ANONYMISATION LEVEL a capture enters a workspace's pcap root at, by its
 * inbox take ({@link Section}). The system's ranges and the private addresses
 * stay at every level but `shareable`, a copy fit to leave the network, whose
 * system the cut no longer finds.
 */
import * as Schema from "effect/Schema"

export const LEVELS = ["keep-all-ips", "keep-sut", "shareable", "none"] as const

export type Level = (typeof LEVELS)[number]

/** The level of a capture nothing states one for. */
export const DEFAULT: Level = "keep-all-ips"

export const Level = Schema.Literals(LEVELS)

/** Whether `text` names a level. */
export const isLevel = (text: string): text is Level => (LEVELS as ReadonlyArray<string>).includes(text)

/** The configuration file's `[anonymise]` section. */
export const Section = Schema.Struct({
  level: Schema.optionalKey(Level).annotateKey({
    description: "The level a capture copied into the inbox is taken at where nothing beside it states one. keep-all-ips: numbers, names, hosts and charging ids faked, every address kept; keep-sut: public peers faked too; shareable: every address faked, so it yields no case; none: taken as it is.",
    default: DEFAULT
  })
})
