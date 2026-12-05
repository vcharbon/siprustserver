/**
 * The calls of `calls/` (`README.md`, "The calls"): each source loads as a case source
 * (`@sip/rig` `CaseSource`, which refuses a cell that does not decode or names a resource it does
 * not carry), its cells under the ids a pack names them by, each claiming the one call record of
 * its call; a cell talking asks for signalling and media, one silent for signalling alone. In the
 * called party's calls every in-dialog request but the ACK confirming the dialog is sent on the
 * called party's leg `B` and reaches the caller's leg `A`: the BYE in the first, the re-INVITE,
 * its ACK and the BYE in the second.
 */
import { CaseSource, type CompiledCell } from "@sip/rig"
import * as Effect from "effect/Effect"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { describe, expect, it } from "vitest"

const CALLS = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "calls")

/** Each source of `calls/` and the ids of the cells it yields, in order. */
const SOURCES: ReadonlyArray<readonly [string, ReadonlyArray<string>]> = [
  ["alice-calls-bob", ["alice-calls-bob", "alice-calls-bob-who-is-busy"]],
  ["called-party-hangs-up", ["called-party-hangs-up", "called-party-hangs-up-after-offering-again"]],
  ["caller-cancels", ["caller-cancels-while-it-rings"]],
  ["early-media", ["early-media-bob-talks-before-he-answers"]],
  ["forked-early-dialogs", ["forked-early-dialogs-the-ringing-fork-answers"]],
  ["hold-and-resume", ["hold-and-resume"]],
  ["telephone-events", ["telephone-events-both-ways"]]
]

/** The cells of the source `name` of `calls/`, as the base loads them. */
const cellsOf = (name: string): Promise<ReadonlyArray<CompiledCell.CompiledCell>> =>
  Effect.runPromise(CaseSource.load(path.join(CALLS, `${name}.ts`)))

describe("the calls of calls/", () => {
  for (const [name, ids] of SOURCES) {
    it(`${name}.ts yields ${ids.join(", ")}, each claiming its call's record and asking for media where it talks`, async () => {
      const cells = await cellsOf(name)
      expect(cells.map((cell) => cell.id)).toEqual(ids)
      for (const cell of cells) {
        expect(cell.claims, cell.id).toEqual({ "call-records": { count: 1 } })
        const talks = (cell.document.media?.streams.length ?? 0) > 0
        expect(cell.planes ?? ["signalling"], cell.id).toEqual(talks ? ["signalling", "media"] : ["signalling"])
      }
    })
  }
})

describe("the called party's calls, its own requests", () => {
  /**
   * The in-dialog requests of the cell `id` but the ACK confirming the dialog, each as
   * `<leg> <op> <method>`, in the flow's order.
   */
  const inDialogRequestsOf = async (id: string): Promise<ReadonlyArray<string>> => {
    const cell = (await cellsOf("called-party-hangs-up")).find((one) => one.id === id)
    expect(cell, id).toBeDefined()
    return cell!.document.flow.flatMap((node) =>
      (node.op === "send" || node.op === "expect") && node.in_dialog === true && node.confirms_dialog !== true && node.msg.method !== undefined
        ? [`${node.leg} ${node.op} ${node.msg.method}`]
        : []
    )
  }

  it("sends the BYE on the called party's leg, reaching the caller", async () => {
    expect(await inDialogRequestsOf("called-party-hangs-up")).toEqual(["B send BYE", "A expect BYE"])
  })

  it("sends the re-INVITE, its ACK and the BYE on the called party's leg, each reaching the caller", async () => {
    expect(await inDialogRequestsOf("called-party-hangs-up-after-offering-again")).toEqual([
      "B send INVITE",
      "A expect INVITE",
      "B send ACK",
      "A expect ACK",
      "B send BYE",
      "A expect BYE"
    ])
  })
})
