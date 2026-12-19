/**
 * `siprig-source`, the base image's `source` command on the corpus route
 * (`@sip/cli` `Commands.Source`: `add` launches an ingest job, `--cut` cuts
 * what it left stale, `--wait` waits for it; `list`), over the base's
 * deployment (`base-corpus-main.ts`). The entry point of an ingest job.
 */
import { Commands } from "@sip/cli"
import { FACTS, runCorpus } from "./base-corpus-main.ts"

runCorpus(Commands.Source.command(FACTS))
