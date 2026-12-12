/**
 * The generic header policy a system's header-delta file is held against
 * (`@sip/delta-rules` `header-deltas.ts`): the registry's header names and a
 * deployment's own, the stack-managed set and the body's entity headers, and
 * the messages an RFC MUST protects.
 */
import type { HeaderPolicy } from "@sip/delta-rules/header-deltas"
import { STACK_MANAGED } from "./header-lists.js"
import { HEADER_MUSTS } from "./header-musts.js"
import { SIP_HEADER_NAMES } from "./sip-header-names.js"

const REGISTERED: ReadonlySet<string> = new Set(SIP_HEADER_NAMES)

const MANAGED: ReadonlySet<string> = new Set(STACK_MANAGED)

/**
 * Whether the canonical `header` is a MIME entity header (RFC 2045 §9:
 * MIME-Version and every `Content-` field): a statement about the body the
 * message carries, which the stack states with that body.
 */
const isEntityHeader = (header: string): boolean =>
  header === "mime-version" || (header.startsWith("content-") && header.length > "content-".length)

/** The generic policy, knowing the registry's names and those `ownKnows` answers for (a deployment's private headers, by canonical name). */
export const headerPolicyWith = (ownKnows: (header: string) => boolean): HeaderPolicy => ({
  knows: (header) => REGISTERED.has(header) || ownKnows(header),
  stackManages: (header) => MANAGED.has(header) || isEntityHeader(header),
  protected: HEADER_MUSTS
})
