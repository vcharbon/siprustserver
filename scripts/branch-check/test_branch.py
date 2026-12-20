"""Checks of the gates on what a branch adds (scripts/branch_lines.py, comments.py --added,
clippy-new.py) and of doc-size.py and future-sizes.sh's verdict, on throwaway repositories.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, SCRIPTS)
import branch_lines  # noqa: E402


class Repo(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name
        self.git("init", "-q", "-b", "develop")
        self.write("a.rs", "fn a() {\n    // old\n}\n")
        self.commit()
        self.git("checkout", "-q", "-b", "work")

    def git(self, *args):
        subprocess.run(["git", "-C", self.root, "-c", "user.name=t", "-c", "user.email=t@example.com",
                        *args], check=True, capture_output=True)

    def write(self, rel, text):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "x")

    def script(self, name, *args):
        return subprocess.run([os.path.join(SCRIPTS, name), "-C", self.root, *args],
                              capture_output=True, text=True)


class Added(Repo):
    def test_committed_uncommitted_and_untracked_lines_count(self):
        self.write("a.rs", "fn a() {\n    // old\n    b();\n}\n")
        self.commit()
        self.write("a.rs", "fn a() {\n    // old\n    b();\n    c();\n}\n")
        self.write("n.rs", "x\ny\n")
        found = branch_lines.added(self.root, "develop")
        self.assertEqual(found["a.rs"], {3, 4})
        self.assertLessEqual({1, 2}, found["n.rs"])

    def test_an_added_line_that_reads_like_a_file_header_names_no_file(self):
        self.write("a.rs", "fn a() {\n++ b/z.rs\n    // old\n}\n// new\n")
        self.assertEqual(branch_lines.added(self.root, "develop"), {"a.rs": {2, 5}})

    def test_a_base_that_is_no_commit_is_refused(self):
        for base in ("", "devlop"):
            for script in ("comments.py", "clippy-new.py"):
                args = ["--added"] if script == "comments.py" else ["--messages", os.devnull]
                r = self.script(script, *args, "--base", base)
                self.assertEqual(r.returncode, 2, f"{script} {base!r}: {r.stderr}")


class CommentsAdded(Repo):
    def test_an_added_comment_fails_and_an_old_one_does_not(self):
        self.write("a.rs", "/// Doc.\nfn a() {\n    // old\n    b(); // new\n}\n")
        r = self.script("comments.py", "--added")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("a.rs:4", r.stderr)
        self.assertNotIn("a.rs:3", r.stderr)

    def test_a_doc_comment_and_a_bare_pointer_pass(self):
        self.write("b.rs", "/// Doc.\nfn b() {\n    // ADR-0051 §3\n    c();\n}\n")
        r = self.script("comments.py", "--added")
        self.assertEqual(r.returncode, 0, r.stderr)


class ClippyNew(Repo):
    def message(self, code, level, line, end=None):
        return json.dumps({"reason": "compiler-message", "message": {
            "level": level, "code": {"code": code}, "rendered": f"{code} at {line}\n",
            "spans": [{"is_primary": True, "file_name": "a.rs", "line_start": line,
                       "line_end": end or line}]}})

    def judged(self, *messages):
        self.write("a.rs", "fn a() {\n    // old\n    b();\n}\n\nfn c() {\n}\n")
        log = os.path.join(self.root, "log.json")
        with open(log, "w", encoding="utf-8") as f:
            f.write("\n".join(messages))
        return self.script("clippy-new.py", "--messages", log)

    def test_the_ratcheted_lint_reads_the_body_under_the_signature_clippy_names(self):
        long = "clippy::too_many_lines"
        self.assertEqual(self.judged(self.message(long, "warning", 1)).returncode, 1)

    def test_the_ratcheted_lint_passes_on_a_function_the_branch_left_alone(self):
        self.write("a.rs", "fn a() {\n    // old\n}\n\nfn c() {\n    d();\n}\n")
        self.commit()
        self.git("branch", "-f", "develop", "work")
        self.write("a.rs", "fn a() {\n    // old\n}\n\nfn c() {\n    d();\n    e();\n}\n")
        log = os.path.join(self.root, "log.json")
        with open(log, "w", encoding="utf-8") as f:
            f.write(self.message("clippy::too_many_lines", "warning", 1))
        self.assertEqual(self.script("clippy-new.py", "--messages", log).returncode, 0)

    def test_any_other_warning_fails_wherever_it_is(self):
        self.assertEqual(self.judged(self.message("dead_code", "warning", 1)).returncode, 1)


class Locks(Repo):
    def locks(self, *args):
        return subprocess.run([os.path.join(SCRIPTS, "locks.sh"), *args, self.root],
                              capture_output=True, text=True).returncode

    def test_a_stale_lock_fails_and_one_refreshed_but_not_committed_fails_under_committed(self):
        self.write("src/lib.rs", "")
        self.write("Cargo.toml", '[package]\nname = "one"\nversion = "0.1.0"\n')
        self.write("Cargo.lock", 'version = 4\n\n[[package]]\nname = "old"\nversion = "0.1.0"\n')
        self.commit()
        self.assertEqual(self.locks(), 1)
        subprocess.run(["cargo", "metadata", "--offline", "--format-version", "1"],
                       cwd=self.root, check=True, capture_output=True)
        self.assertEqual((self.locks(), self.locks("--committed")), (0, 1))
        self.commit()
        self.assertEqual(self.locks("--committed"), 0)


class DocSize(Repo):
    def test_a_file_takes_its_first_cap_and_a_glob_with_no_file_fails(self):
        self.write("docs/big.md", "x" * 30)
        self.write("docs/small.md", "x" * 10)
        self.write("doc-size.caps", "docs/big.md 30\ndocs/*.md 10\n")
        self.assertEqual(self.script("doc-size.py").returncode, 0)
        self.write("docs/small.md", "x" * 11)
        r = self.script("doc-size.py")
        self.assertEqual((r.returncode, "docs/small.md is 11 bytes, cap 10" in r.stderr), (1, True))
        self.write("doc-size.caps", "gone/*.md 10\n")
        self.assertEqual(self.script("doc-size.py").returncode, 1)


class FutureSizes(Repo):
    def verdict(self, base, head):
        self.write("base", base)
        self.write("head", head)
        return subprocess.run([os.path.join(SCRIPTS, "future-sizes.sh"), "--compare",
                               os.path.join(self.root, "base"), os.path.join(self.root, "head")],
                              capture_output=True, text=True).returncode

    def test_a_big_future_that_grew_fails_and_a_small_one_passes(self):
        self.assertEqual(self.verdict("a::run\t16000\n", "a::run\t17000\n"), 1)
        self.assertEqual(self.verdict("a::run\t1000\n", "a::run\t3000\n"), 0)

    def test_a_moved_future_is_judged_by_its_growth(self):
        self.assertEqual(self.verdict("a::run\t16000\n", "b::run\t17000\n"), 1)


if __name__ == "__main__":
    unittest.main()
