/**
 * Prints the flows document at `argv[2]` as `readFlowsFile` reads it, as JSON
 * on stdout: the process `flows-file.test.ts` runs under a scaled-down string
 * cap.
 */
import { readFlowsFile } from "../src/flows-file.js"

const file = process.argv[2]
if (file === undefined) throw new Error("usage: read-flows.ts <flows.json>")
process.stdout.write(JSON.stringify(readFlowsFile(file)))
