/**
 * `siprig-retire`, the base image's `retire` command on the corpus route
 * (`@sip/cli` `Commands.Retire`), over the base's deployment
 * (`base-corpus-main.ts`). The entry point of a retire job.
 */
import { Commands } from "@sip/cli"
import { FACTS, runCorpus } from "./base-corpus-main.ts"

runCorpus(Commands.Retire.command(FACTS))
