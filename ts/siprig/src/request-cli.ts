/**
 * `siprig-request`, the base image's `request` command on the corpus route
 * (`@sip/cli` `Commands.Request`: the calls a replay job on one lane
 * resolves), over the base's deployment (`base-corpus-main.ts`).
 */
import { Commands } from "@sip/cli"
import { FACTS, runCorpus } from "./base-corpus-main.ts"

runCorpus(Commands.Request.command(FACTS))
