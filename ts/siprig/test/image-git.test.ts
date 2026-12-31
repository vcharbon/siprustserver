/** The image's `git` in a workspace: a commit needs no identity, one the repository states wins, and a gc keeps the worktrees it cannot see. */
import { execFileSync } from "node:child_process"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import { expect, it } from "vitest"
import { KIT_DIR } from "./kit-harness.ts"

const git = (dir: string, ...args: ReadonlyArray<string>): string =>
  execFileSync(path.join(KIT_DIR, "image/bin/git"), args, { cwd: dir, encoding: "utf8", env: { PATH: process.env["PATH"], HOME: dir } }).trim()

it("commits as the tool where nothing names an author, and as the repository's own where it does", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "image-git-"))
  try {
    git(dir, "init", "-q")
    git(dir, "commit", "-q", "--allow-empty", "-m", "one")
    expect(git(dir, "log", "-1", "--format=%an <%ae>, %cn <%ce>")).toBe("siprig <siprig@localhost>, siprig <siprig@localhost>")
    git(dir, "config", "user.name", "Own")
    git(dir, "config", "user.email", "own@example.org")
    git(dir, "commit", "-q", "--allow-empty", "-m", "two")
    expect(git(dir, "log", "-1", "--format=%an <%ae>, %cn <%ce>")).toBe("Own <own@example.org>, Own <own@example.org>")
    expect(git(dir, "config", "--get", "safe.directory")).toBe("*")
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
})

it("keeps the record of a worktree whose directory is not in the container, however long unused, when it collects garbage", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "image-git-"))
  try {
    const top = path.join(dir, "main")
    fs.mkdirSync(top)
    git(top, "init", "-q")
    git(top, "commit", "-q", "--allow-empty", "-m", "one")
    const worktree = path.join(dir, "elsewhere")
    git(top, "worktree", "add", "-q", worktree)
    fs.renameSync(worktree, path.join(dir, "not-mounted"))
    const unused = new Date(Date.now() - 365 * 24 * 3600 * 1000)
    for (const file of ["index", "gitdir"]) fs.utimesSync(path.join(top, ".git/worktrees/elsewhere", file), unused, unused)
    git(top, "gc", "--quiet")
    expect(git(top, "worktree", "list")).toContain(worktree)
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
})
