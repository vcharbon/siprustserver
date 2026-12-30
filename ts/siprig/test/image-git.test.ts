/** The image's `git` in a workspace: a commit needs no identity, and one the repository states wins. */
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
