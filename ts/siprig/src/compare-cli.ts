/**
 * `siprig-compare`, the base image's `compare` command on the corpus route
 * (`@sip/cli` `Commands.Compare`: two run sets, call by call), over the
 * base's deployment (`base-corpus-main.ts`).
 */
import { Commands } from "@sip/cli"
import { FACTS, runCorpus } from "./base-corpus-main.ts"

runCorpus(Commands.Compare.command(FACTS))
