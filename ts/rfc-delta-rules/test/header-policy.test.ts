/**
 * The generic header policy: which names it knows, which the stack manages,
 * and which messages an RFC MUST protects.
 */
import { protects } from "@sip/delta-rules/header-deltas"
import { describe, expect, it } from "vitest"
import { HEADER_MUSTS } from "../src/header-musts.js"
import { headerPolicyWith } from "../src/header-policy.js"

const policy = headerPolicyWith((header) => header === "x-route-tag")

describe("the generic header policy", () => {
  it("knows the registry's names and a deployment's own", () => {
    for (const name of ["allow", "p-asserted-identity", "user-to-user", "x-route-tag"]) expect(policy.knows(name), name).toBe(true)
    expect(policy.knows("x-unheard-of")).toBe(false)
  })

  it("manages the dialog and routing set, the bound set, the body descriptors, Supported and P-Early-Media", () => {
    for (const name of ["via", "from", "contact", "content-length", "rseq", "rack", "require", "session-expires", "content-type", "supported", "p-early-media"]) {
      expect(policy.stackManages(name), name).toBe(true)
    }
  })

  it("manages every MIME entity header of the body, a Content- field the lists do not name included", () => {
    for (const name of ["mime-version", "content-id", "content-transfer-encoding", "content-description"]) {
      expect(policy.stackManages(name), name).toBe(true)
    }
    expect(policy.stackManages("content-")).toBe(false)
  })

  it("leaves the advertisements a system relays or states, and its product banner, declarable", () => {
    for (const name of ["allow", "accept", "allow-events", "server", "user-agent"]) expect(policy.stackManages(name), name).toBe(false)
  })

  it("names only headers it knows, each protected message citing its clause", () => {
    for (const must of HEADER_MUSTS) {
      expect(policy.knows(must.header), must.header).toBe(true)
      expect(must.rfc).toMatch(/^RFC \d+ §/)
    }
  })

  it("protects Allow left off a 405 and nowhere else in the class", () => {
    expect(policy.protected.some((must) => protects(must, "allow", "left-off", "response:405:INVITE"))).toBe(true)
    expect(policy.protected.some((must) => protects(must, "allow", "left-off", "response:403:INVITE"))).toBe(false)
    expect(policy.protected.some((must) => protects(must, "allow", "stated", "response:405:INVITE"))).toBe(false)
  })
})
