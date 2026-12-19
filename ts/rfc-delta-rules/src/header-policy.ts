/**
 * The generic header policy a system's header-delta file is held against
 * (`@sip/delta-rules` `header-deltas.ts`): the registry's header names and a
 * deployment's own, the stack-managed set, and the messages an RFC MUST
 * protects.
 */
import type { HeaderPolicy } from "@sip/delta-rules/header-deltas"
import { STACK_MANAGED } from "./header-lists.js"
import { HEADER_MUSTS } from "./header-musts.js"
import { SIP_HEADER_NAMES } from "./sip-header-names.js"

const REGISTERED: ReadonlySet<string> = new Set(SIP_HEADER_NAMES)

/** The generic policy, knowing the registry's names and those `ownKnows` answers for (a deployment's private headers, by canonical name). */
export const headerPolicyWith = (ownKnows: (header: string) => boolean): HeaderPolicy => ({
  knows: (header) => REGISTERED.has(header) || ownKnows(header),
  stackManaged: new Set(STACK_MANAGED),
  protected: HEADER_MUSTS
})
