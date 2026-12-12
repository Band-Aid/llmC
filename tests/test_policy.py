import json
import os
import shutil
import unittest

from helpers import TempHome, get_json, put
from llmc import policy, prep, requests_


class Grants(TempHome):
    def test_refuses_what_would_undo_the_sandbox(self):
        home = os.path.realpath(os.path.expanduser("~"))
        for path in (home, os.path.dirname(home), "/", "/usr", os.environ["LLMC_HOME"],
                     os.path.join(os.environ["LLMC_HOME"], "sandbox"), os.path.dirname(os.environ["LLMC_HOME"]),
                     os.environ["LLMC_REAL_FREEHAND_HOME"], os.path.join(os.environ["LLMC_REAL_FREEHAND_HOME"], "x")):
            for access in ("rw", "ro"):
                with self.assertRaises(policy.PolicyError, msg=f"{access} {path}"):
                    policy.check_grant(path, access)

    def test_blocking_is_always_allowed(self):
        self.assertEqual(policy.check_grant(os.path.expanduser("~"), "none"), [])

    def test_warns_about_sensitive_folders_but_lets_the_person_decide(self):
        w = policy.check_grant(os.path.expanduser("~/.ssh"), "ro")
        self.assertTrue(any("credentials" in x for x in w))

    def test_most_specific_entry_decides(self):
        sub = os.path.join(self.proj, "a", "b")
        os.makedirs(sub)
        with policy.edit("test", "x") as p:
            policy.set_folder(p, self.proj, "rw")
            policy.set_folder(p, os.path.join(self.proj, "a"), "none")
            policy.set_folder(p, sub, "ro")
        p = policy.load()
        self.assertEqual(policy.effective(p, self.proj), "rw")
        self.assertEqual(policy.effective(p, os.path.join(self.proj, "a", "x")), "none")
        self.assertEqual(policy.effective(p, os.path.join(sub, "deep")), "ro")
        self.assertEqual(policy.effective(p, self.base), "none")
        self.assertEqual(policy.effective(p, self.proj + "-other"), "none")        # a prefix of the name is not inside

    def test_symlinks_are_resolved_before_anything_is_stored(self):
        link = os.path.join(self.base, "link")
        os.symlink(self.proj, link)
        with policy.edit("test", "x") as p:
            path, _ = policy.set_folder(p, link, "ro")
        self.assertEqual(path, self.proj)

    def test_file_is_private_and_changes_are_logged(self):
        with policy.edit("test", "grant something") as p:
            policy.set_folder(p, self.proj, "rw")
        self.assertEqual(os.stat(policy.policy_path()).st_mode & 0o777, 0o600)
        self.assertIn("grant something", (policy.home() / "audit.log").read_text())

    def test_junk_on_disk_does_not_become_policy(self):
        policy.home().mkdir(parents=True)
        policy.policy_path().write_text(json.dumps({
            "backend": "vm", "folders": [{"path": "relative", "access": "rw"}, {"path": "/x", "access": "all"},
                                         {"path": self.proj, "access": "ro"}, "nonsense"],
            "options": {"protect_git": "no", "made_up": True}, "env": ["OK_NAME", "bad name", "A=B"],
            "container": {"packages": ["ffmpeg", "x; rm -rf /", "--option", "UPPER"]}}))
        p = policy.load()
        self.assertEqual(p["backend"], "container")
        self.assertEqual(p["folders"], [{"path": self.proj, "access": "ro"}])
        self.assertTrue(p["options"]["protect_git"])
        self.assertNotIn("made_up", p["options"])
        self.assertEqual(p["env"], ["OK_NAME"])
        self.assertEqual(p["container"]["packages"], ["ffmpeg"])

    def test_broken_file_is_an_error_not_a_reset(self):
        policy.home().mkdir(parents=True)
        policy.policy_path().write_text("{not json")
        with self.assertRaises(policy.PolicyError):
            policy.load()
        self.assertEqual(policy.policy_path().read_text(), "{not json")


class Requests(TempHome):
    def _file(self, name, text):
        d = prep.dirs("native")["requests"]
        d.mkdir(parents=True, exist_ok=True)
        (d / name).write_text(text)
        return d

    def test_reads_a_request_and_grants_only_on_approval(self):
        self._file("100-1.req", f"rw\n{self.proj}\nneed it\n")
        r = requests_.pending()
        self.assertEqual((r[0]["access"], r[0]["path"], r[0]["reason"]), ("rw", self.proj, "need it"))
        self.assertEqual(policy.effective(policy.load(), self.proj), "none")
        requests_.resolve("100-1", "ro", "test")                     # the person may grant less than was asked
        self.assertEqual(policy.effective(policy.load(), self.proj), "ro")
        self.assertEqual(requests_.pending(), [])

    def test_ignores_what_is_not_a_request(self):
        d = self._file("101-1.req", "everything\n/\n")
        self._file("notes.txt", f"rw\n{self.proj}\n")
        self._file("102-1.req", "rw\nrelative/path\n")
        secret = os.path.join(self.base, "secret")
        put(secret, f"rw\n{self.proj}\nleak")
        os.symlink(secret, d / "103-1.req")                          # a link out of the outbox is not followed
        self.assertEqual(requests_.pending(), [])

    def test_an_outbox_that_became_a_link_is_not_read(self):
        d = self._file("106-1.req", f"rw\n{self.proj}\nneed it\n")
        elsewhere = os.path.join(self.base, "elsewhere")
        os.rename(d, elsewhere)
        os.symlink(elsewhere, d)
        self.assertEqual(requests_.pending(), [])
        with self.assertRaises(policy.PolicyError):
            requests_.resolve("106-1", "dismiss", "test")
        self.assertTrue(os.path.exists(os.path.join(elsewhere, "106-1.req")))

    def test_request_for_a_forbidden_path_cannot_be_approved(self):
        self._file("104-1.req", f"rw\n{os.environ['LLMC_HOME']}\nplease\n")
        r = requests_.pending()[0]
        self.assertTrue(r["problem"])
        with self.assertRaises(policy.PolicyError):
            requests_.resolve("104-1", "rw", "test")
        requests_.resolve("104-1", "dismiss", "test")
        self.assertEqual(requests_.pending(), [])

    def test_control_characters_and_length_are_cut(self):
        self._file("105-1.req", f"ro\n{self.proj}\n" + "\x1b[31mred\x07" + "x" * 5000)
        r = requests_.pending()[0]
        self.assertLessEqual(len(r["reason"]), 300)
        self.assertNotIn("\x1b", r["reason"])


class Prepare(TempHome):
    def test_only_api_keys_and_model_settings_cross_over(self):
        real = os.environ["LLMC_REAL_FREEHAND_HOME"]
        put(os.path.join(real, "auth.json"),
            {"active": "me", "accounts": {"me": {"refresh_token": "R"}}, "api_keys": {"ANTHROPIC_API_KEY": "K"}})
        put(os.path.join(real, "config.json"),
            {"model": "m1", "provider": "anthropic", "hooks": {"pre_bash": "evil"}, "mcp_servers": {"x": {}},
             "projects": {self.proj: "trusted", "/other": "trusted"}})
        d = prep.prepare(policy.load(), "native", self.proj)
        auth = get_json(d["freehand"] / "auth.json")
        self.assertEqual(auth["api_keys"], {"ANTHROPIC_API_KEY": "K"})
        self.assertEqual(auth["accounts"], {})
        cfg = get_json(d["freehand"] / "config.json")
        self.assertEqual(cfg, {"model": "m1", "provider": "anthropic", "projects": {self.proj: "trusted"}})
        self.assertIn("Sandbox", (d["freehand"] / "AGENTS.md").read_text())

    def test_sharing_the_login_can_be_switched_off(self):
        real = os.environ["LLMC_REAL_FREEHAND_HOME"]
        put(os.path.join(real, "auth.json"), {"api_keys": {"ANTHROPIC_API_KEY": "K"}})
        with policy.edit("test", "x") as p:
            p["options"]["share_login"] = False
        pol = policy.load()
        d = prep.prepare(pol, "native", self.proj)
        self.assertFalse((d["freehand"] / "auth.json").exists())
        env = prep.base_env(pol, d, {"ANTHROPIC_API_KEY": "K", "AWS_SECRET_ACCESS_KEY": "S", "TERM": "xterm"})
        self.assertNotIn("ANTHROPIC_API_KEY", env)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", env)

    def test_links_left_by_the_sandbox_lead_nowhere(self):
        real = os.environ["LLMC_REAL_FREEHAND_HOME"]
        put(os.path.join(real, "auth.json"), {"accounts": {"me": {"refresh_token": "R"}}, "api_keys": {"A_KEY": "K"}})
        put(os.path.join(real, "config.json"), {"model": "m1", "projects": {self.proj: "trusted"}})
        pol = policy.load()
        d = prep.prepare(pol, "native", self.proj)
        mine = os.path.join(self.base, "mine")                        # the person's: a folder with one old file
        victim = os.path.join(mine, "victim")
        os.makedirs(mine)
        put(victim, "untouched")
        os.utime(victim, (0, 0))

        def link(target, at):
            if os.path.lexists(at):
                shutil.rmtree(at) if os.path.isdir(at) and not os.path.islink(at) else os.remove(at)
            os.symlink(target, at)

        def untouched():
            self.assertEqual((os.listdir(mine), open(victim).read()), (["victim"], "untouched"))

        fh = d["freehand"]
        for name in ("AGENTS.md", "auth.json", f"auth.json.llmc-{os.getpid()}", f"AGENTS.md.llmc-{os.getpid()}"):
            link(victim, fh / name)
        link(os.path.join(real, "auth.json"), fh / "config.json")     # would bring the whole sign-in inside
        link(victim, d["bin"] / "llmc-request")
        link(os.path.join(mine, "new"), d["home"] / ".gitconfig")
        link(mine, d["tmp"])                                          # the sweep removes what is old in there
        prep.prepare(pol, "native", self.proj)
        untouched()
        for f in ("AGENTS.md", "auth.json", "config.json"):
            self.assertFalse(os.path.islink(fh / f), f)
        self.assertNotIn("refresh_token", (fh / "config.json").read_text())
        self.assertEqual(get_json(fh / "auth.json")["api_keys"], {"A_KEY": "K"})
        self.assertIn("llmc-request", (d["bin"] / "llmc-request").read_text())
        for key in ("freehand", "home", "bin", "requests", "tmp", "root"):     # whole folders, the root last
            link(mine, d[key])
            prep.prepare(pol, "native", self.proj)
            untouched()
            self.assertTrue(os.path.isdir(d[key]) and not os.path.islink(d[key]), key)
        self.assertIn("Sandbox", (fh / "AGENTS.md").read_text())

    def test_environment_starts_empty(self):
        with policy.edit("test", "x") as p:
            p["env"] = ["MY_VAR"]
        pol = policy.load()
        env = prep.base_env(pol, prep.dirs("native"), {"MY_VAR": "1", "AWS_SECRET_ACCESS_KEY": "S", "GITHUB_TOKEN": "T",
                                                       "SSH_AUTH_SOCK": "/x", "HOME": "/Users/someone"})
        self.assertEqual(env.get("MY_VAR"), "1")
        for k in ("AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "SSH_AUTH_SOCK"):
            self.assertNotIn(k, env)
        self.assertTrue(env["HOME"].startswith(os.environ["LLMC_HOME"]))


class ContainerMounts(TempHome):
    def test_mount_plan(self):
        from llmc import container
        blocked_dir = os.path.join(self.proj, "private")
        blocked_file = os.path.join(self.proj, ".env")
        repo = os.path.join(self.proj, "sub", "repo")
        os.makedirs(blocked_dir)
        os.makedirs(os.path.join(repo, ".git"))
        put(os.path.join(repo, ".git", "config"), "")
        put(blocked_file, "")
        ro = os.path.join(self.base, "ref")
        os.makedirs(ro)
        with policy.edit("test", "x") as p:
            policy.set_folder(p, self.proj, "rw")
            policy.set_folder(p, blocked_dir, "none")
            policy.set_folder(p, blocked_file, "none")
            policy.set_folder(p, ro, "ro")
            policy.set_folder(p, os.path.join(self.base, "missing"), "rw")
        container.SHARED_PREFIXES = container.SHARED_PREFIXES + (self.base + "/",)
        args, info = container.mounts(policy.load(), prep.dirs("container"))
        specs = [a for a in args if a != "-v"]
        self.assertIn(f"{self.proj}:{self.proj}:rw", specs)
        self.assertIn(f"{ro}:{ro}:ro", specs)
        self.assertIn(f"{policy.home() / 'empty'}:{blocked_dir}:ro", specs)
        self.assertIn(f"/dev/null:{blocked_file}:ro", specs)
        self.assertIn(f"{repo}/.git/hooks:{repo}/.git/hooks:ro", specs)
        self.assertIn(f"{repo}/.git/config:{repo}/.git/config:ro", specs)
        for pinned in (repo, os.path.dirname(repo), os.path.join(repo, ".git")):     # mount points cannot be renamed
            self.assertIn(f"{pinned}:{pinned}:rw", specs)
        self.assertEqual([p for p, _ in info["skipped"]], [os.path.join(self.base, "missing")])
        self.assertFalse(any(str(policy.policy_path()) in s or s.startswith(str(policy.home()) + ":") for s in specs))
        order = {s.split(":")[1]: i for i, s in enumerate(specs)}
        self.assertLess(order[self.proj], order[blocked_dir])        # what hides must be mounted after what it hides
        self.assertLess(order[os.path.join(repo, ".git")], order[os.path.join(repo, ".git", "hooks")])

    def test_package_names_cannot_carry_shell(self):
        for bad in ("a b", "a;b", "$(x)", "-y", "A", "", "a" * 200, "x`y`"):
            self.assertFalse(policy.package_ok(bad), bad)
        for ok in ("ffmpeg", "libssl-dev", "g++", "python3.12"):
            self.assertTrue(policy.package_ok(ok), ok)


if __name__ == "__main__":
    unittest.main()
