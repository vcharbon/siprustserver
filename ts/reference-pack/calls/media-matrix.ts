/**
 * The media matrix against a system that relays a re-INVITE to the other party: sources and
 * numberings, moves, digits, early media, strangers and paths (`shared/media/`).
 */
import { mediaMatrix } from "./shared/media/matrix.ts"

export default mediaMatrix({ reinvites: "relayed" })
