/**
 * The reference pack's suites. Their timeouts are generous: a loaded box
 * stretches every step into a slow pass, never a spurious timeout. A file
 * stands a system, its endpoints and a store of its own, so at most one runs
 * per two cores: the rig's own bounds hold.
 */
import { defineConfig } from "vitest/config"

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    maxWorkers: "50%",
    testTimeout: 300_000,
    hookTimeout: 300_000
  }
})
