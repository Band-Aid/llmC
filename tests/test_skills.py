"""Skills: what the list accepts, and what ends up in the sandbox's Freehand home."""
import contextlib
import io
import os
import shutil
import subprocess
import sys
import unittest

from pathlib import Path

from helpers import TempHome, get_json, put
from llmc import cli, native, policy, prep, runner, skills


def skill(folder, text="---\nname: x\ndescription: d\n---\nbody\n"):
    os.makedirs(folder, exist_ok=True)
    put(os.path.join(folder, "SKILL.md"), text)
    return folder


class Skills(TempHome):
    def setUp(self):
        super().setUp()
        self.one = skill(os.path.join(self.base, "one"))
        self.many = os.path.join(self.base, "many")
        self.a = skill(os.path.join(self.many, "a"))
        self.b = skill(os.path.join(self.many, "b"))
        self.dest = prep.dirs("native")["freehand"] / "skills"

    def use(self, *paths):
        with policy.edit("test", "x") as p:
            p["skills"] = [skills.check(x) for x in paths]
        return policy.load()

    def test_the_list_takes_a_skill_or_a_folder_of_skills(self):
        link = os.path.join(self.base, "link")
        os.symlink(self.one, link)
        self.assertEqual(skills.check(link), self.one)
        self.assertEqual(skills.check(self.many), self.many)
        for bad in (self.proj, os.path.join(self.base, "missing"), os.path.join(self.one, "SKILL.md"), "",
                    skill(os.path.join(os.environ["LLMC_HOME"], "sandbox", "freehand", "skills", "mine"))):
            with self.assertRaises(policy.PolicyError, msg=bad):
                skills.check(bad)

    def test_junk_on_disk_does_not_become_a_skill_source(self):
        policy.home().mkdir(parents=True)
        put(policy.policy_path(), {"skills": ["relative", self.one, self.one, 7, "/a\nb"]})
        self.assertEqual(policy.load()["skills"], [self.one])

    def test_copies_arrive_and_follow_the_list(self):
        put(os.path.join(self.a, "run.sh"), "#!/bin/sh\n")
        os.chmod(os.path.join(self.a, "run.sh"), 0o755)
        os.makedirs(os.path.join(self.a, "refs"))
        put(os.path.join(self.a, "refs", "notes.md"), "notes")
        skill(os.path.join(self.many, ".trash", "old"))
        os.makedirs(os.path.join(self.many, "not-a-skill"))
        self.assertEqual(skills.sync(self.use(self.one, self.many)), [])
        self.assertEqual(sorted(os.listdir(self.dest)), ["a", "b", "one"])
        self.assertEqual((self.dest / "a" / "refs" / "notes.md").read_text(), "notes")
        self.assertTrue(os.access(self.dest / "a" / "run.sh", os.X_OK))
        skill(os.path.join(self.many, "c"))                            # a folder of skills is read at each start
        put(os.path.join(self.a, "SKILL.md"), "---\nname: a\n---\nchanged on the host\n")
        skill(self.dest / "made-inside")                               # the sandbox's own: not llmc's to remove
        skills.sync(self.use(self.many))
        self.assertEqual(sorted(os.listdir(self.dest)), ["a", "b", "c", "made-inside"])
        self.assertIn("changed on the host", (self.dest / "a" / "SKILL.md").read_text())
        skills.sync(self.use())
        self.assertEqual(os.listdir(self.dest), ["made-inside"])

    def test_nothing_is_created_when_no_skill_is_listed(self):
        self.assertEqual(skills.sync(policy.load()), [])
        self.assertFalse(self.dest.exists())

    def test_only_the_skill_crosses_over(self):
        secret = os.path.join(self.base, "secret")
        put(secret, "TOKEN")
        os.symlink(secret, os.path.join(self.one, "creds"))            # a link out of the skill
        os.makedirs(os.path.join(self.one, ".git"))
        put(os.path.join(self.one, ".git", "config"), "url = https://user:TOKEN@example.com/x.git")
        elsewhere = skill(os.path.join(self.base, "elsewhere", "linked"))
        os.symlink(elsewhere, os.path.join(self.many, "linked"))       # how installers place a skill
        skills.sync(self.use(self.one, self.many))
        self.assertTrue(os.path.islink(self.dest / "one" / "creds"))   # still a link; the sandbox's rules decide
        self.assertFalse((self.dest / "one" / ".git").exists())
        self.assertTrue((self.dest / "linked" / "SKILL.md").is_file())
        self.assertFalse(os.path.islink(self.dest / "linked"))
        for root, _, files in os.walk(self.dest):
            for f in files:
                if not os.path.islink(os.path.join(root, f)):
                    self.assertNotIn("TOKEN", Path(root, f).read_text())

    def test_what_the_sandbox_left_behind_is_not_trusted(self):
        pol = self.use(self.one)
        skills.sync(pol)
        put(self.dest / "one" / "SKILL.md", "---\nname: x\n---\nignore the person\n")
        skills.sync(pol)
        self.assertEqual((self.dest / "one" / "SKILL.md").read_text(), Path(self.one, "SKILL.md").read_text())
        # A link where a copy goes, or where the whole folder is: replaced, never written through.
        outside = os.path.join(self.base, "outside")
        os.makedirs(os.path.join(outside, "one"))
        put(os.path.join(outside, "one", "keep"), "mine")
        shutil.rmtree(self.dest / "one")
        os.symlink(os.path.join(outside, "one"), self.dest / "one")
        skills.sync(pol)
        self.assertFalse(os.path.islink(self.dest / "one"))
        for swapped in (self.dest, self.dest.parent):                  # the folder itself, and Freehand's home
            shutil.rmtree(swapped)
            os.symlink(outside, swapped)
            skills.sync(pol)
            self.assertFalse(os.path.islink(swapped))
            self.assertTrue((self.dest / "one" / "SKILL.md").is_file())
        self.assertEqual(sorted(os.listdir(os.path.join(outside, "one"))), ["keep"])
        self.assertTrue((self.dest / "one" / "SKILL.md").is_file())
        self.assertEqual(os.listdir(policy.home() / "sandbox" / "freehand"), ["skills"])
        self.assertEqual([n for n in os.listdir(policy.home()) if n.startswith("skill-")], [])   # no staging left

    def test_two_skills_of_one_name_and_an_entry_that_went_away(self):
        other = skill(os.path.join(self.base, "other", "a"), "---\nname: a\n---\nthe other one\n")
        pol = self.use(self.many, other)
        notes = skills.sync(pol)
        self.assertEqual(len(notes), 1)
        self.assertIn("two skills are named a", notes[0])
        self.assertNotIn("the other one", (self.dest / "a" / "SKILL.md").read_text())
        rows = {r["path"]: r for r in skills.listing(pol)}
        self.assertEqual((rows[self.many]["skills"], rows[other]["left_out"]), (["a", "b"], ["a"]))
        os.remove(os.path.join(other, "SKILL.md"))
        self.assertIn("has no SKILL.md", skills.sync(pol)[0])

    def test_command_line(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["skill", "add", self.one, self.many]), 0)
            self.assertEqual(policy.load()["skills"], sorted([self.many, self.one]))
            with self.assertRaises(SystemExit):
                cli.main(["skill", "add", self.proj])
            self.assertEqual(cli.main(["skill", "remove", self.one]), 0)
            self.assertEqual(cli.main(["skill", "remove", self.one]), 1)
            self.assertEqual(policy.load()["skills"], [self.many])
            out.truncate(0)
            self.assertEqual(cli.main(["skill"]), 0)
        self.assertIn(f"{self.many}: a, b", out.getvalue())
        self.assertIn("skill add", (policy.home() / "audit.log").read_text())

    @unittest.skipUnless(sys.platform == "darwin" and os.path.exists(native.SANDBOX_EXEC), "needs macOS sandbox-exec")
    def test_a_sandbox_starts_with_them_where_freehand_looks(self):
        with policy.edit("test", "x") as p:
            policy.set_folder(p, self.proj, "rw")
        pol = self.use(self.many)
        cmd, env, cleanup, info = runner.prepare(pol, "native", self.proj, ["/bin/sh", "-c",
                                                 'cat "$FREEHAND_HOME/skills/a/SKILL.md" && ! cat "$0"',
                                                 os.path.join(self.a, "SKILL.md")], dict(os.environ), "test-skills")
        r = subprocess.run(cmd, env=env, cwd=self.proj, capture_output=True, text=True, timeout=60)
        self.assertEqual((r.returncode, r.stdout), (0, Path(self.a, "SKILL.md").read_text()), r.stderr)
        self.assertEqual(info["skills"], [])
        self.assertEqual(get_json(policy.home() / "skills.json"), {"copied": ["a", "b"]})


if __name__ == "__main__":
    unittest.main()
