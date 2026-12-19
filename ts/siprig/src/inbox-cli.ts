/**
 * `siprig-inbox`, the base image's inbox take on the corpus route
 * (`base-inbox.ts`), over the base's deployment (`base-corpus-main.ts`). The
 * entry point of an inbox job.
 */
import { BaseInbox } from "./base-inbox.ts"
import { runCorpus } from "./base-corpus-main.ts"

runCorpus(BaseInbox.command)
