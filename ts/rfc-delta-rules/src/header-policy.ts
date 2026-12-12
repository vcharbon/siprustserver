/**
 * The generic header policy a system's header-delta file is held against
 * (`@sip/delta-rules` `header-deltas.ts`): the registry's header names and a
 * deployment's own, the stack-managed set, and the messages an RFC MUST
 * protects.
 */
import type { HeaderPolicy } from "@sip/delta-rules/header-deltas"
import { Wire } from "@sip/pipeline"
import { STACK_MANAGED } from "./header-lists.js"
import { HEADER_MUSTS } from "./header-musts.js"
import { SIP_HEADER_NAMES } from "./sip-header-names.js"

/** The generic policy, knowing `own` (a deployment's private header names, any casing) besides the registry's. */
export const headerPolicyWith = (own: ReadonlyArray<string>): HeaderPolicy => ({
  known: new Set([...SIP_HEADER_NAMES, ...own].map(Wire.canonicalName)),
  stackManaged: new Set(STACK_MANAGED),
  protected: HEADER_MUSTS
})
