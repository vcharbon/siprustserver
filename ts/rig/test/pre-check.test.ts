/**
 * A scope's pre-checks, run as real executables over no cell: a `fail` one
 * answers refuses the scope with its message and a `refused` event, its
 * `close` still run; a `not checkable` refuses nothing and stays the scope's
 * line, but for a required pre-check's, which refuses the scope as does its
 * failed or timed-out collect. An `on-demand` job pre-check runs only for a
 * job that asks for it, and refuses that job as a required one would,
 * whatever the level sets it. A required pre-check a real-clock lane names
 * no part of refuses the scope before any pre-check runs; on a simulated lane
 * it does not. A pre-check a job asks for that a lane excludes, though it has
 * the parts it needs, refuses the job before any pre-check runs. Each line is answered by the pre-check of its entry, the base's
 * own input line by none; no judge of exports runs over a pre-check, and a
 * judge named like a pre-check judges that name's exports alone.
 */
import * as Effect from "effect/Effect"
import * as Result from "effect/Result"
import * as fs from "node:fs"
import * as path from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import * as Collection from "../src/collection.js"
import * as CollectorPlan from "../src/collector-plan.js"
import type * as CollectorRun from "../src/collector-run.js"
import type * as Lanes from "../src/lanes.js"
import * as PreCheck from "../src/pre-check.js"
import * as RigPath from "../src/rig-path.js"
import { memoryLocker, SAMPLES, traceOf } from "./collectors.js"
import * as JudgePlan from "../src/judge-plan.js"
import { laneOf } from "./operations.js"
import { type Entry, run, tree } from "./tree.js"

const made: Array<string> = []

afterEach(() => {
  for (const dir of made.splice(0)) fs.rmSync(dir, { recursive: true, force: true })
})

const STORE = "records-store"

/** A module judge `name` passing its own name once, whatever it reads. */
const passingJudge = (name: string): Record<string, Entry> => ({
  [`judges/${name}/judge.toml`]: `schema = "judge.v1"\nname = "${name}"\nmodule = "./judge.ts"\n`,
  [`judges/${name}/judge.ts`]: `export default () => [{ verification: "${name}", answer: "pass" }]\n`
})

/** Writes the export `name` of the scope directory `holder` as `lines`. */
const writeExport = (holder: string, name: string, lines: ReadonlyArray<string>) => {
  fs.mkdirSync(path.join(holder, "exports"), { recursive: true })
  fs.writeFileSync(path.join(holder, "exports", `${name}.jsonl`), lines.map((line) => `${line}\n`).join(""))
}

const samples = async (extra: Readonly<Record<string, Entry>> = {}) => {
  const root = tree({ ...SAMPLES, ...extra })
  made.push(root)
  const loaded = await run(RigPath.load({ workspace: root }))
  if (!Result.isSuccess(loaded)) throw new Error(`the samples do not load: ${String(loaded.failure)}`)
  return { root, rig: loaded.success }
}

/** `lane` on the real clock. */
const real = (lane: Lanes.Loaded): Lanes.Loaded => ({ ...lane, lane: { ...lane.lane, clock: "real" } })

/** The batch pre-checks named `names` of lane `lane`, as planned under `root`. */
const batchChecks = (rig: RigPath.RigPath, root: string, lane: Lanes.Loaded, names: ReadonlyArray<string>) =>
  CollectorPlan.batchPlanOf(rig, lane, path.join(root, "batch", "collectors"), path.join(root, "batch"))
    .filter((instance) => PreCheck.isPreCheck(instance) && names.includes(instance.id))

/** A sink collecting each event as `<phase> <collector>: <message>`. */
const collecting = () => {
  const events: Array<string> = []
  const sink: CollectorRun.Sink = (event) => Effect.sync(() => void events.push(`${event.phase} ${event.collector}: ${event.message ?? ""}`))
  return { events, sink }
}

describe("a scope's pre-checks", () => {
  it("refuse the scope with a fail's message and a refused event, close the refusing one, and leave a not-checkable a line", async () => {
    const { root, rig } = await samples()
    const { events, sink } = collecting()
    const instances = batchChecks(rig, root, laneOf("a"), ["refusing-check", "unsure-check"])
    const checked = await Effect.runPromise(PreCheck.run(instances, [], { sink, locker: memoryLocker() }))
    const down = "nothing takes SIP on 192.0.2.1:5060: the target is down"
    expect(checked.refusal).toBe(down)
    expect(events).toContain(`refused refusing-check: ${down}`)
    expect(checked.answers.verifications.map((line) => [line.name, line.answer])).toEqual([
      ["target-up", "fail"],
      ["unsure-check", "not-checkable"]
    ])
    expect(traceOf(root)).toEqual(["collect refusing-check", "collect unsure-check", "close refusing-check"])
  })

  it("refuse nothing for a fail of a check their instance's lanes do not make, its line not-checked for the lane's reason", async () => {
    const { root, rig } = await samples()
    const { events, sink } = collecting()
    const reason = "this lab has no SIP target"
    const instances = batchChecks(rig, root, laneOf("a"), ["refusing-check"]).map((instance) => ({
      ...instance,
      notChecked: new Map([["target-up", reason]])
    }))
    const checked = await Effect.runPromise(PreCheck.run(instances, [], { sink, locker: memoryLocker() }))
    expect(checked.refusal).toBeUndefined()
    expect(checked.answers.verifications).toEqual([{ name: "target-up", source: "refusing-check", answer: "not-checked", message: reason }])
    expect(events.some((event) => event.startsWith("refused"))).toBe(false)
  })

  it("refuse nothing where none fails", async () => {
    const { root, rig } = await samples()
    const { events, sink } = collecting()
    const instances = batchChecks(rig, root, laneOf("a"), ["unsure-check"])
    const checked = await Effect.runPromise(PreCheck.run(instances, [], { sink, locker: memoryLocker() }))
    expect(checked.refusal).toBeUndefined()
    expect(checked.answers.verifications[0]?.message).toContain("the lab cannot be asked")
    expect(events.some((event) => event.startsWith("refused"))).toBe(false)
  })

  it("answer each line by the pre-check of its entry: the base's own input line, after them, refuses nothing of theirs", async () => {
    const { root, rig } = await samples()
    writeExport(path.join(root, "batch"), "stray", ["not a line"])
    const { events, sink } = collecting()
    const instances = batchChecks(rig, root, laneOf("a"), ["refusing-check", "pre-check"])
    const checked = await Effect.runPromise(PreCheck.run(instances, [], { sink, locker: memoryLocker() }))
    const down = "nothing takes SIP on 192.0.2.1:5060: the target is down"
    expect(checked.refusal).toBe(down)
    expect(events.filter((event) => event.startsWith("refused"))).toEqual([`refused refusing-check: ${down}`])
    expect(checked.answers.verifications.map((line) => [line.name, line.source, line.answer])).toEqual([
      ["target-up", "refusing-check", "fail"],
      ["target-up", "refusing-check", "not-checkable"],
      ["input", "rig", "not-checkable"]
    ])
  })

  it("run no judge of the scope's exports, though the scope's options hand them", async () => {
    const { root, rig } = await samples(passingJudge("seen"))
    const holder = path.join(root, "batch")
    writeExport(holder, "seen", [JSON.stringify({ record: { n: 1 }, key: "c1@test" })])
    const exportJudges = JudgePlan.exportJudgesOn(rig, laneOf("a"), holder)
    expect(exportJudges.judges.map((one) => one.judge.name)).toEqual(["seen"])
    const { sink } = collecting()
    const instances = batchChecks(rig, root, laneOf("a"), ["refusing-check"])
    const options: CollectorRun.Options = { sink, locker: memoryLocker(), exportJudges }
    const checked = await Effect.runPromise(PreCheck.run(instances, [], options))
    expect(checked.refusal).toBe("nothing takes SIP on 192.0.2.1:5060: the target is down")
    expect(checked.answers.verifications.map((line) => [line.name, line.answer])).toEqual([["target-up", "fail"]])
    expect(fs.existsSync(path.join(holder, "judges"))).toBe(false)
  })
})

describe("a judge named like a pre-check", () => {
  it("judges that name's exports alone: no pre-check reads what a scope did", async () => {
    const { root, rig } = await samples(passingJudge("pre-check"))
    expect(CollectorPlan.batchPlanOf(rig, laneOf("a"), root, root).map((instance) => instance.id)).toContain("pre-check")
    expect(JudgePlan.exportJudgesOn(rig, laneOf("a"), root).judges.map((one) => one.judge.name)).toEqual(["pre-check"])
  })
})

describe("a required pre-check", () => {
  /** What the required pre-check `name` comes to on its own: the refusal, its refused events, its lines' answers. */
  const alone = async (name: string) => {
    const { root, rig } = await samples()
    const { events, sink } = collecting()
    const checked = await Effect.runPromise(PreCheck.run(batchChecks(rig, root, laneOf("a"), [name]), [], { sink, locker: memoryLocker() }))
    return {
      refusal: checked.refusal,
      refused: events.filter((event) => event.startsWith("refused")),
      answers: checked.answers.verifications.map((line) => [line.name, line.answer])
    }
  }

  it("refuses its scope where it answers not checkable, saying what it could not check and why", async () => {
    const said = "the required pre-check required-blind could not check lab-reachable: the lab cannot be asked"
    expect(await alone("required-blind")).toEqual({
      refusal: said,
      refused: [`refused required-blind: ${said}`],
      answers: [["lab-reachable", "not-checkable"]]
    })
  })

  it("refuses its scope where its collect fails, quoting the step", async () => {
    const { refusal, refused, answers } = await alone("required-failing")
    expect(refusal).toMatch(/^the required pre-check required-failing could not check required-failing: collect exited 3: the lab cannot be asked/)
    expect(refused).toEqual([`refused required-failing: ${refusal}`])
    expect(answers).toEqual([["required-failing", "not-checkable"]])
  })

  it("refuses its scope where its collect outlives its bound", async () => {
    const { refusal, answers } = await alone("required-hanging")
    expect(refusal).toMatch(/^the required pre-check required-hanging could not check required-hanging: collect /)
    expect(answers).toEqual([["required-hanging", "not-checkable"]])
  })
})

describe("an on-demand pre-check", () => {
  it("runs only for a job that asks for it, and refuses that job where its collect fails, as a required one does", async () => {
    const { root, rig } = await samples()
    const jobChecks = (asked: ReadonlyArray<string>) =>
      CollectorPlan.jobPlanOf(rig, [laneOf("a")], path.join(root, "job", "collectors"), path.join(root, "job"), asked)
        .filter(PreCheck.isPreCheck)
    expect(jobChecks([]).map((instance) => instance.id)).toEqual([])
    const asked = jobChecks(["asked-check"])
    expect(asked.map((instance) => [instance.id, instance.asked])).toEqual([["asked-check", true]])
    const { events, sink } = collecting()
    const checked = await Effect.runPromise(PreCheck.run(asked, [], { sink, locker: memoryLocker() }))
    expect(checked.refusal).toMatch(/^the asked pre-check asked-check could not check asked-check: collect exited 3: the lab cannot be asked/)
    expect(events.filter((event) => event.startsWith("refused"))).toEqual([`refused asked-check: ${checked.refusal}`])
    expect(traceOf(root)).toEqual(["collect asked-check"])
  })

  it("refuses the job that asks for it where it cannot check, whatever the level sets it", async () => {
    const { root, rig } = await samples()
    const refusalUnder = async (level: Collection.Level) => {
      const settings = Collection.settingsOf({ set: level }, "set")
      const checks = CollectorPlan.jobPlanOf(rig, [laneOf("a")], path.join(root, "job", "collectors"), path.join(root, "job"), ["asked-check"], settings)
        .filter(PreCheck.isPreCheck)
      const { sink } = collecting()
      return (await Effect.runPromise(PreCheck.run(checks, [], { sink, locker: memoryLocker() }))).refusal
    }
    const refused = /^the asked pre-check asked-check could not check asked-check: collect exited 3/
    expect(await refusalUnder({ never: ["asked-check"] })).toMatch(refused)
    expect(await refusalUnder({ always: ["asked-check"] })).toMatch(refused)
    expect(await refusalUnder({ "on-failure": ["asked-check"] })).toMatch(refused)
  })
})

/** The job pre-check `guard-check`, set `always` by default and needing a records store, its collect traced. */
const GUARD_CHECK: Record<string, Entry> = {
  "collectors/guard-check/collector.toml": `schema = "collector.v1"\nname = "guard-check"\nscope = "job"\nat = "before"\n` +
    `default = "always"\nneeds = ["${STORE}"]\n[run]\ncollect = "./collect"\n`,
  "collectors/guard-check/collect": { text: `#!/bin/sh\necho "collect guard-check" >> ../../trace\n`, executable: true }
}

/** `lane` excluding the collectors `names` in its `[collectors]`. */
const excluding = (lane: Lanes.Loaded, names: ReadonlyArray<string>): Lanes.Loaded => ({
  ...lane,
  lane: { ...lane.lane, collectors: { exclude: names } as never }
})

describe("an asked pre-check a lane excludes", () => {
  it("refuses the job that asks for it, before any pre-check runs, where the lane has the parts it needs", async () => {
    const { root, rig } = await samples(GUARD_CHECK)
    const stored = excluding(laneOf("stored", { [STORE]: "targets/x.toml" }), ["guard-check"])
    const bare = excluding(laneOf("bare"), ["guard-check"])
    const kept = laneOf("kept", { [STORE]: "targets/y.toml" })
    const lanes = [stored, bare, kept]
    expect(PreCheck.unwiredOf(rig, lanes)).toEqual([])
    const unwired = PreCheck.unwiredOf(rig, lanes, ["guard-check"])
    const said = "stored excludes guard-check, a pre-check the job asks for (lanes/stored.toml)"
    expect(unwired).toEqual([{ collector: "guard-check", lane: "stored", message: said }])
    const checks = CollectorPlan.jobPlanOf(rig, lanes, path.join(root, "job", "collectors"), path.join(root, "job"), ["guard-check"])
      .filter(PreCheck.isPreCheck)
    const { events, sink } = collecting()
    const checked = await Effect.runPromise(PreCheck.run(checks, unwired, { sink, locker: memoryLocker() }))
    expect(checked.refusal).toBe(said)
    expect(events).toEqual([`refused guard-check: ${said}`])
    expect(traceOf(root)).toEqual([])
  })
})

describe("a required pre-check a lane names no part of", () => {
  it("refuses on a real-clock lane, before any pre-check runs, and not on a simulated one or one naming the part", async () => {
    const { root, rig } = await samples()
    const lanes = [real(laneOf("bare")), laneOf("simulated"), real(laneOf("stored", { [STORE]: "targets/x.toml" }))]
    const unwired = PreCheck.unwiredOf(rig, lanes)
    expect(unwired.map((one) => [one.collector, one.lane])).toEqual([["required-check", "bare"]])
    const { events, sink } = collecting()
    const instances = batchChecks(rig, root, laneOf("a"), ["refusing-check"])
    const checked = await Effect.runPromise(PreCheck.run(instances, unwired, { sink, locker: memoryLocker() }))
    const said = "bare names no records-store part, which the required pre-check required-check needs (lanes/bare.toml)"
    expect(checked.refusal).toBe(said)
    expect(checked.answers.verifications).toEqual([{ name: "required-check", source: "required-check", answer: "fail", message: said }])
    expect(events).toEqual([`refused required-check: ${said}`])
    expect(traceOf(root)).toEqual([])
  })

  it("refuses nothing on a lane stating its check among those it does not make, and runs nowhere there, the part named or not", async () => {
    const { rig } = await samples()
    const declaring = { notChecked: new Map([["required-check", "no store on this lane"]]) }
    const bare: Lanes.Loaded = { ...real(laneOf("bare")), ...declaring }
    const stored: Lanes.Loaded = { ...real(laneOf("stored", { [STORE]: "targets/x.toml" })), ...declaring }
    const making = real(laneOf("making", { [STORE]: "targets/x.toml" }))
    const plannedOver = (lanes: ReadonlyArray<Lanes.Loaded>) =>
      CollectorPlan.jobPlanOf(rig, lanes, "/j", "/j").filter((instance) => instance.collector.name === "required-check").map((instance) => instance.lanes)
    expect(PreCheck.unwiredOf(rig, [bare, stored])).toEqual([])
    expect(plannedOver([bare, stored])).toEqual([])
    expect(plannedOver([stored, making]), "over the lane making it alone").toEqual([["making"]])
  })

  it("states its check not-checked of the job where no lane of the job makes it, and not where one does, nor of a batch or a cell", async () => {
    const { rig } = await samples()
    const declared: Lanes.Loaded = { ...real(laneOf("bare")), notChecked: new Map([["required-check", "no store on this lane"]]) }
    const making = real(laneOf("stored", { [STORE]: "targets/x.toml" }))
    expect([...CollectorPlan.notCheckedIn(rig, [declared], "job")]).toEqual([["required-check", "no store on this lane"]])
    expect([...CollectorPlan.notCheckedIn(rig, [declared, making], "job")]).toEqual([])
    expect([...CollectorPlan.notCheckedIn(rig, [declared], "batch")]).toEqual([])
    expect([...CollectorPlan.notCheckedIn(rig, [declared], "cell")]).toEqual([])
  })
})
