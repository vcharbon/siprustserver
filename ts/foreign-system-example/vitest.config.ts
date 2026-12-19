/**
 * The example pack's suite: its lane and cases loaded, with no container, no
 * database and no call.
 */
import { defineConfig } from "vitest/config"

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    testTimeout: 60_000
  }
})
