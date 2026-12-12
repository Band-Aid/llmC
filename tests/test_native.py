"""The macOS sandbox for real: build a profile from a policy and try to cross it."""
import http.server
import os
import socket
import subprocess
import sys
import threading
import unittest

from helpers import TempHome, put
from llmc import native, policy, prep


@unittest.skipUnless(sys.platform == "darwin" and os.path.exists(native.SANDBOX_EXEC), "needs macOS sandbox-exec")
class NativeSandbox(TempHome):
    def setUp(self):
        super().setUp()
        self.ro = os.path.join(self.base, "ref")
        self.out = os.path.join(self.base, "elsewhere")
        self.blocked = os.path.join(self.proj, "private")
        for d in (self.ro, self.out, self.blocked):
            os.makedirs(d)
        for d in (self.ro, self.out, self.blocked, self.proj):
            put(os.path.join(d, "file"), "content")
        with policy.edit("test", "x") as p:
            policy.set_folder(p, self.proj, "rw")
            policy.set_folder(p, self.ro, "ro")
            policy.set_folder(p, self.blocked, "none")

    def sh(self, script, **options):
        if options:
            with policy.edit("test", "x") as p:
                p["options"].update(options)
        pol = policy.load()
        prep.prepare(pol, "native", self.proj)
        profile, info = native.build(pol, self.proj, dict(os.environ), no_write=prep.host_code())
        path = os.path.join(self.base, "profile.sb")
        put(path, profile)
        return subprocess.run(native.command(path, ["/bin/sh", "-c", script]), env=info["env"], cwd=self.proj,
                              capture_output=True, text=True, timeout=60)

    def ok(self, script, **o):
        r = self.sh(script, **o)
        self.assertEqual(r.returncode, 0, f"should work: {script}\n{r.stderr}")
        return r.stdout

    def denied(self, script, **o):
        r = self.sh(script, **o)
        self.assertNotEqual(r.returncode, 0, f"should be denied: {script}\n{r.stdout}")

    def test_folders(self):
        self.assertEqual(self.ok(f'cat "{self.proj}/file" && echo new > "{self.proj}/made" && cat "{self.ro}/file"'),
                         "contentcontent")
        self.assertTrue(os.path.exists(os.path.join(self.proj, "made")))
        self.denied(f'cat "{self.out}/file"')
        self.denied(f'ls "{self.out}"')
        self.denied(f'echo x > "{self.out}/made"')
        self.denied(f'echo x > "{self.ro}/made"')
        self.denied(f'cat "{self.blocked}/file"')
        self.denied(f'echo x > "{self.blocked}/made"')
        for gone in (os.path.join(self.out, "made"), os.path.join(self.ro, "made"), os.path.join(self.blocked, "made")):
            self.assertFalse(os.path.exists(gone))

    def test_a_link_out_of_a_granted_folder_leads_nowhere(self):
        os.symlink(os.path.join(self.out, "file"), os.path.join(self.proj, "link"))
        self.denied(f'cat "{self.proj}/link"')

    def test_its_own_permissions_and_your_home_are_out_of_reach(self):
        home = os.path.realpath(os.path.expanduser("~"))
        self.denied(f'cat "{policy.policy_path()}"')
        self.denied(f'echo "{{}}" > "{policy.policy_path()}"')
        self.denied(f'ls "{policy.home()}"')
        self.denied(f'ls "{home}"')
        self.denied(f'ls "{home}/Library"')
        self.denied('ls /private/tmp')
        self.denied(f'touch "{policy.source_root()}/x"')
        self.ok('touch "$HOME/x" && touch "$TMPDIR/y" && test "$HOME" != "' + home + '"')

    def test_its_own_folders_stay_folders(self):
        # llmc writes into these outside the sandbox at the next start; a link in the place of one would lead that
        # (or, for the root, the next sandbox's own access) to wherever it points.
        own = sorted({str(p) for b in policy.BACKENDS for p in prep.dirs(b).values()})
        self.sh("; ".join(f'mv "{p}" "{self.proj}/aside-{i}"; rmdir "{p}"; ln -s "{self.out}" "{p}"'
                          for i, p in enumerate(own)))
        self.assertEqual(len(own), 7)
        for p in own:
            self.assertTrue(os.path.isdir(p) and not os.path.islink(p), p)
        self.assertEqual([n for n in os.listdir(self.proj) if n.startswith("aside")], [])
        self.ok('echo x > "$HOME/f" && echo x > "$TMPDIR/f" && mkdir "$HOME/d" && mv "$HOME/d" "$HOME/e" && '
                'rm -r "$HOME/f" "$TMPDIR/f" "$HOME/e"')
        self.denied(f'cat "{self.out}/file"')

    def test_no_way_to_ask_the_rest_of_the_mac_for_help(self):
        self.denied('open -a Calculator')
        self.denied('osascript -e "tell application \\"Finder\\" to get name of home"')
        self.denied('defaults read com.apple.finder')
        self.denied('sandbox-exec -p "(version 1)(allow default)" /usr/bin/true')
        self.denied('kill -0 1')
        self.assertEqual(self.ok('pbpaste; true').strip(), "")

    def test_git_hooks_and_config_of_existing_repositories(self):
        repo = os.path.join(self.proj, "repo")
        subprocess.run(["git", "init", "-q", repo], check=True)
        self.denied(f'echo x >> "{repo}/.git/config"')
        self.denied(f'echo x > "{repo}/.git/hooks/pre-commit"')
        self.denied(f'mv "{repo}/.git" "{repo}/.git2"')
        self.denied(f'mv "{repo}" "{repo}2"')
        self.ok(f'cd "{repo}" && echo a > a && git add a && git -c user.name=t -c user.email=t@t commit -qm t')
        self.ok(f'cd "{self.proj}" && git init -q fresh && test -f fresh/.git/config')      # new repositories still work
        self.ok(f'echo x >> "{repo}/.git/config"', protect_git=False)

    def test_localhost_and_unix_sockets(self):
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"host-service")

            def log_message(self, *a):
                pass
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        sock_path = os.path.join(self.proj, "s.sock")                # even inside a granted folder
        s = socket.socket(socket.AF_UNIX)
        s.bind(sock_path)
        s.listen(1)
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}/"
            self.assertNotIn("host-service", self.sh(f'curl -s -m 3 {url}').stdout)
            self.denied(f'nc -U "{sock_path}" < /dev/null')
            # and the same probe does get through once the person allows it: the check above is not vacuous
            self.assertIn("host-service", self.sh(f'curl -s -m 3 {url}', localhost=True).stdout)
        finally:
            srv.shutdown()
            srv.server_close()
            s.close()

    def test_shared_tmp_is_a_switch(self):
        marker = f"/private/tmp/llmc-test-{os.getpid()}"
        try:
            self.denied(f'touch {marker}')
            self.ok(f'touch {marker}', shared_tmp=True)
        finally:
            if os.path.exists(marker):
                os.unlink(marker)

    def test_tools_can_be_switched_off(self):
        if not os.path.isdir("/opt/homebrew/bin"):
            self.skipTest("no Homebrew here")
        self.ok('ls /opt/homebrew/bin >/dev/null')
        with policy.edit("test", "x") as p:
            p["native"]["tools"]["homebrew"] = False
        self.denied('ls /opt/homebrew/bin')
        self.assertNotIn("/opt/homebrew", self.ok('echo $PATH'))


if __name__ == "__main__":
    unittest.main()
