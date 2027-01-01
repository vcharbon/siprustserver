/**
 * The reference pack's media matrix against a system that answers a re-INVITE itself, as
 * FreeSWITCH does: the other party sees none of it.
 *
 * Four cells fail, each on what this FreeSWITCH does:
 * - a new source in mid call with a clean numbering: it lets the new timestamps through under its
 *   own one SSRC (RFC 3550 §5.1 has one clock for it);
 * - a stranger before the party: it takes the first source that reaches its port as the party;
 * - a party behind a filtering translator that rebinds: it learns a party's address at the start
 *   of the call only;
 * - two reliable early dialogs talking at once: it relays the 183 of the first fork alone.
 */
import { mediaMatrix } from "@sip/reference-pack/calls/shared/media/matrix.ts"

export default mediaMatrix({ reinvites: "answered" })
