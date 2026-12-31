/** What a run records of the workspace's own repository (`@sip/workspace` `repository.ts`) where it can state no commit, and the advice it prints. */
import { NodeServices } from "@effect/platform-node"
import { Repository } from "@sip/workspace"
import * as Effect from "effect/Effect"
import * as fs from "node:fs"
import * as path from "node:path"
import { expect, it } from "vitest"
import { checkout, git, tree } from "./kit-harness.ts"

const recorded = (root: string) =>
  Effect.runPromise(Repository.componentOf(["rig.toml"], root).pipe(Effect.provide(NodeServices.layer)))

it.each([".", "sip-tests"])("asks for a first commit where the repository that holds the workspace %s has none", async (at) => {
  const top = tree({ "rig.toml": "", "sip-tests/rig.toml": "" })
  try {
    git(top, "init", "-q")
    const one = await recorded(path.join(top, at))
    expect(one?.component).toMatchObject({ name: "workspace", sha: null, dirty: null })
    expect(one?.note).toContain("has no commit yet")
    expect(one?.note).not.toContain("--repository")
  } finally {
    fs.rmSync(top, { recursive: true, force: true })
  }
})

it("asks for the repository where the git directory of a worktree is not visible", async () => {
  const top = checkout("main", { "rig.toml": "" })
  try {
    const worktree = path.join(top, "worktree")
    git(top, "worktree", "add", "-q", worktree)
    fs.renameSync(path.join(top, ".git"), path.join(top, "not-mounted"))
    const one = await recorded(worktree)
    expect(one?.component).toMatchObject({ sha: null, dirty: null })
    expect(one?.note).toContain("`up --repository`")
  } finally {
    fs.rmSync(top, { recursive: true, force: true })
  }
})
