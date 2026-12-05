/**
 * `siprig-delete`, the base image's `delete` command on the corpus route
 * (`@sip/cli` `Commands.Delete`), over the base's deployment
 * (`base-corpus-main.ts`). The entry point of a delete job.
 */
import { Commands } from "@sip/cli"
import { FACTS, runCorpus } from "./base-corpus-main.ts"

runCorpus(Commands.Delete.command(FACTS))
