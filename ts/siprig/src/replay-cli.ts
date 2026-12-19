/**
 * `siprig-replay`, the base image's `replay` command on the corpus route
 * (`@sip/cli` `Commands.Replay`: a cut's cases replayed on one lane of the
 * pack, one run row per capture), over the base's deployment
 * (`base-corpus-main.ts`). The entry point of a replay job.
 */
import { Commands } from "@sip/cli"
import { FACTS, runCorpus } from "./base-corpus-main.ts"

runCorpus(Commands.Replay.command(FACTS))
