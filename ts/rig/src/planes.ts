/**
 * The planes a case injects around a lane's target (ADR-0060 appendix §11):
 * its signalling, its media, or both. A case stating none injects its
 * signalling alone; one asking for media asks for its signalling too, which
 * sets up the call its media rides. A lane whose target carries no media
 * runs a case asking for media on its signalling alone, sending no media
 * around the target, and the cell reports its media not exercised there; it
 * does not fail for it.
 */
import * as Schema from "effect/Schema"

export const PLANES = ["signalling", "media"] as const
export type Plane = (typeof PLANES)[number]

/** What a case states it injects: one plane or both, each once. */
export const Stated = Schema.NonEmptyArray(Schema.Literals(PLANES)).check(Schema.isUnique())

/** What a case stating no planes injects. */
export const SIGNALLING_ONLY: ReadonlyArray<Plane> = ["signalling"]

/** The planes `stated` asks for, in {@link PLANES}' order: {@link SIGNALLING_ONLY} where it states none, its signalling beside any media it states. */
export const askedOf = (stated: ReadonlyArray<Plane> | undefined): ReadonlyArray<Plane> =>
  stated === undefined ? SIGNALLING_ONLY : PLANES.filter((plane) => plane === "signalling" || stated.includes(plane))

/** `planes` as a reader is shown them: `signalling + media`. */
export const textOf = (planes: ReadonlyArray<Plane>): string => (planes.length === 0 ? "none" : planes.join(" + "))
