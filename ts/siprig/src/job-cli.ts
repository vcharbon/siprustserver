/**
 * `siprig-job`, the base image's `job` command on the corpus route
 * (`@sip/cli` `Commands.Job`: `start`, `stop`, `list`, `wait`, `restart`,
 * `reap`), over the base's deployment (`base-corpus-main.ts`).
 */
import { Commands } from "@sip/cli"
import { FACTS, runCorpus } from "./base-corpus-main.ts"

runCorpus(Commands.Job.command(FACTS))
