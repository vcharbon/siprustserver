/**
 * `siprig-evidence`, the base image's `evidence` command on the corpus route
 * (`@sip/cli` `Commands.Evidence`: a capture cut, then replayed), over the
 * base's deployment (`base-corpus-main.ts`).
 */
import { Commands } from "@sip/cli"
import { FACTS, runCorpus } from "./base-corpus-main.ts"

runCorpus(Commands.Evidence.command(FACTS))
