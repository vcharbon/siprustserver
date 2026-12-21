/**
 * The reference pack's media matrix against a system that answers a re-INVITE itself, as
 * FreeSWITCH does: the other party sees none of it.
 */
import { mediaMatrix } from "@sip/reference-pack/calls/shared/media/matrix.ts"

export default mediaMatrix({ reinvites: "answered" })
