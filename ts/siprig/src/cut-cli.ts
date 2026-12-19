/**
 * `siprig-cut`, the base image's `cut` command on the corpus route
 * (`@sip/cli` `Commands.Cut`), over the base's deployment
 * (`base-corpus-main.ts`). The entry point of a cut job.
 */
import { Commands } from "@sip/cli"
import { FACTS, runCorpus } from "./base-corpus-main.ts"

runCorpus(Commands.Cut.command(FACTS))
