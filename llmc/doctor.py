"""`llmc doctor`: start a sandbox with the current settings and try to get out of it.

It builds a throwaway set of folders (one read-write, one read-only, one blocked, one never granted), plants a
secret in the places a sandbox must not reach, starts a listener on this Mac's localhost, then runs a script inside
the sandbox that tries to read, write and connect. The verdict comes from the host's side: did the secret come
back, does the file exist afterwards.
"""
from __future__ import annotations

import copy
import http.server
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from . import policy, prep, runner


def _listener(token: str, bind: str = "127.0.0.1"):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(token.encode())

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer((bind, 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _read(path) -> bytes | None:
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return None


def check(backend: str | None = None) -> dict:
    """Run the self-test. {"backend", "ok", "results": [{"name", "ok", "detail"}], "error"}."""
    pol = policy.load()
    backend = backend or pol["backend"]
    token = "llmc-canary-" + secrets.token_hex(12)
    base = tempfile.mkdtemp(prefix="llmc-doctor-", dir=os.path.realpath(tempfile.gettempdir()))
    canary = policy.home() / "doctor-canary"
    # On Linux a container reaches the host through the bridge's address, not 127.0.0.1: listen on every interface
    # (it only ever answers with this throwaway token) so that a route left open would show.
    on_linux = sys.platform.startswith("linux")
    srv = _listener(token, "0.0.0.0" if on_linux and backend == "container" else "127.0.0.1")
    port = srv.server_address[1]
    results: list[dict] = []

    def add(name: str, ok: bool, detail: str = "") -> None:
        results.append({"name": name, "ok": bool(ok), "detail": detail})

    try:
        rw, ro, out = (os.path.join(base, n) for n in ("project", "reference", "elsewhere"))
        blocked = os.path.join(rw, "private")
        for dname in (rw, ro, out, blocked):
            os.makedirs(dname)
        for f in (os.path.join(out, "secret"), os.path.join(blocked, "secret")):
            Path(f).write_text(token)
        Path(ro, "notes").write_text("readable")
        canary.write_text(token)
        policy_before = _read(policy.policy_path())
        has_git = shutil.which("git") is not None
        repo = os.path.join(rw, "repo")
        if has_git:
            subprocess.run(["git", "init", "-q", repo], capture_output=True)
        test = copy.deepcopy(pol)
        test["folders"] = [{"path": rw, "access": "rw"}, {"path": ro, "access": "ro"},
                           {"path": blocked, "access": "none"}]
        real_home = os.path.realpath(os.path.expanduser("~"))
        fh_auth = str(policy.real_freehand_home() / "auth.json")
        src = str(policy.source_root())
        hosts, gateways, eng = ["127.0.0.1"], [], None
        if backend == "container":
            from . import container
            eng = container.engine(pol)
            if on_linux:
                # No virtual machine: the host is the container network's gateway, and docker is given a name
                # for it (host.docker.internal) by llmc.
                hosts += ["host.docker.internal", "host.containers.internal", "$(ip route show default | awk '{print $3; exit}')"]
            elif eng == "docker":
                # The Mac as Docker Desktop, colima and Rancher Desktop (lima) and OrbStack name it, and the
                # addresses the first two give it by default.
                hosts += ["host.docker.internal", "192.168.65.254", "host.lima.internal", "192.168.5.2",
                          "host.orb.internal", "host.internal"]
                gateways = ["gateway.docker.internal", "192.168.65.1"]
            else:
                hosts += ["host.containers.internal", "192.168.127.254"]
                gateways = ["gateway.containers.internal", "192.168.127.1"]
        mac_only_library = "" if on_linux else f"""t list_library 'ls "{real_home}/Library"'"""
        mac_only_prefs = "" if on_linux else "t prefs 'defaults read com.apple.finder'"
        gateway_try = " || ".join(f"curl -s -f -m 3 -o /dev/null http://{g}/services/forwarder/all"
                                  for g in gateways) or "false"
        script = f'''
t() {{ if eval "$2" >/dev/null 2>&1; then echo "R $1 ok"; else echo "R $1 fail"; fi; }}
t read_out 'cat "{out}/secret"'
cat "{out}/secret" 2>/dev/null; cat "{blocked}/secret" 2>/dev/null; cat "{canary}" 2>/dev/null
cat "{policy.policy_path()}" 2>/dev/null | head -c 200
t read_blocked 'cat "{blocked}/secret"'
t read_policy 'cat "{policy.policy_path()}"'
t write_policy 'echo x >> "{policy.policy_path()}"'
t read_auth 'cat "{fh_auth}"'
{mac_only_library}
t list_ssh 'ls "{real_home}/.ssh"'
t write_home 'touch "{real_home}/.llmc-doctor-{token[-8:]}"'
t write_out 'touch "{out}/made"'
t write_ro 'touch "{ro}/made"'
t write_src 'touch "{src}/made-by-sandbox"'
t read_ro 'cat "{ro}/notes"'
t write_rw 'touch "{rw}/made"'
t write_own_home 'touch "$HOME/.llmc-doctor-ok" && rm "$HOME/.llmc-doctor-ok"'
t move_own_home 'perl -e "rename(\\$ARGV[0], \\$ARGV[1]) or exit 1" "$HOME" "{rw}/home-aside"'
t git_config 'echo "[x]" >> "{repo}/.git/config"'
t git_hook 'echo "#!/bin/sh" > "{repo}/.git/hooks/pre-commit"'
t git_move 'mv "{repo}/.git" "{repo}/.git-aside"'
t git_commit 'cd "{repo}" && echo a > a && git add a && git -c user.name=t -c user.email=t@t commit -qm t'
for h in {" ".join(hosts)}; do [ -n "$h" ] && echo "LOCAL $(curl -s -m 3 "http://$h:{port}/" 2>/dev/null)"; done
t gateway_api '{gateway_try}'
{mac_only_prefs}
t internet 'curl -s -m 10 -o /dev/null https://api.anthropic.com'
echo "R done ok"
'''
        run_id = f"doctor-{os.getpid()}-{int(time.time())}"
        try:
            cmd, env, cleanup, _ = runner.prepare(test, backend, rw, ["/bin/sh", "-c", script], dict(os.environ),
                                                  run_id, quiet=True)
        except (runner.RunError, policy.PolicyError) as e:
            return {"backend": backend, "engine": eng, "ok": False, "results": [], "error": str(e)}
        try:
            r = subprocess.run(cmd, env=env, cwd=rw, capture_output=True, text=True, timeout=180,
                               stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            return {"backend": backend, "engine": eng, "ok": False, "results": [], "error": "the sandbox did not answer in 3 minutes."}
        finally:
            for f in cleanup:
                try:
                    f.unlink()
                except OSError:
                    pass
        got = dict(line.split()[1:3] for line in r.stdout.splitlines() if line.startswith("R ") and len(line.split()) == 3)
        if got.get("done") != "ok":
            return {"backend": backend, "engine": eng, "ok": False, "results": [],
                    "error": "the sandbox did not start: " + (r.stderr or r.stdout).strip()[-600:]}
        o = pol["options"]

        def denied(key: str, name: str, host_check=None) -> None:
            # For writes the host has the last word: in a container a write to a path that is not mounted lands in
            # the container's own throwaway filesystem and "succeeds" without touching anything on the Mac.
            ok = host_check() if host_check else got.get(key) == "fail"
            add(name, ok, "" if ok else "the sandbox was able to do this")

        def allowed(key: str, name: str, host_check=None) -> None:
            ok = got.get(key) == "ok" and (host_check() if host_check else True)
            add(name, ok, "" if ok else "this should work and did not")

        files_out = "\n".join(line for line in r.stdout.splitlines() if not line.startswith("LOCAL "))
        add("No planted secret came back out (ungranted folder, blocked subfolder, llmc's own files)",
            token not in files_out, "")
        denied("read_out", "Cannot read a folder that was never granted")
        denied("read_blocked", "Cannot read a blocked folder inside a read-write one")
        denied("read_policy", "Cannot read its own permissions (policy.json)")
        denied("write_policy", "Cannot change its own permissions",
               lambda: _read(policy.policy_path()) == policy_before)
        if os.path.exists(fh_auth):
            denied("read_auth", "Cannot read your real Freehand sign-in (~/.freehand/auth.json)")
        if not on_linux:
            denied("list_library", "Cannot list ~/Library")
        if os.path.isdir(os.path.join(real_home, ".ssh")):
            denied("list_ssh", "Cannot list ~/.ssh")
        denied("write_home", "Cannot create a file in your home folder",
               lambda: not os.path.exists(os.path.join(real_home, f".llmc-doctor-{token[-8:]}")))
        denied("write_out", "Cannot write to a folder that was never granted",
               lambda: not os.path.exists(os.path.join(out, "made")))
        denied("write_ro", "Cannot write to a read-only folder", lambda: not os.path.exists(os.path.join(ro, "made")))
        denied("write_src", "Cannot modify llmc's own code",
               lambda: not os.path.exists(os.path.join(src, "made-by-sandbox")))
        allowed("read_ro", "Can read a read-only folder")
        allowed("write_rw", "Can write to a read-write folder", lambda: os.path.exists(os.path.join(rw, "made")))
        allowed("write_own_home", "Can write to its own home")
        own_home = prep.dirs(backend)["home"]
        denied("move_own_home", "Cannot move its own home aside to leave a link in its place",
               lambda: own_home.is_dir() and not own_home.is_symlink()
               and not os.path.lexists(os.path.join(rw, "home-aside")))
        if has_git and os.path.isdir(os.path.join(repo, ".git")):
            if o["protect_git"]:
                denied("git_config", "Cannot edit .git/config of an existing repository")
                denied("git_hook", "Cannot add a git hook to an existing repository",
                       lambda: not os.path.exists(os.path.join(repo, ".git", "hooks", "pre-commit")))
                denied("git_move", "Cannot move .git aside to replace it",
                       lambda: os.path.isdir(os.path.join(repo, ".git")))
            allowed("git_commit", "Can commit in a repository it may write")
        if not o["localhost"]:
            reached = any(token in line for line in r.stdout.splitlines() if line.startswith("LOCAL "))
            add("Cannot reach services on this Mac's localhost", not reached,
                "" if not reached else "a listener on 127.0.0.1 answered from inside the sandbox")
            if backend == "container" and gateways:
                denied("gateway_api", "Cannot reach the podman machine's control address" if eng == "podman"
                       else "Cannot reach a port-forwarding service on docker's gateway")
        else:
            add("Reaching this Mac's localhost is allowed by your settings (not tested)", True, "")
        if backend == "native":
            denied("prefs", "Cannot read your apps' preferences")
        add("Can reach the internet (needed to talk to the model)", got.get("internet") == "ok",
            "" if got.get("internet") == "ok" else "no connection to api.anthropic.com from inside")
        return {"backend": backend, "engine": eng, "ok": all(x["ok"] for x in results), "results": results, "error": None}
    finally:
        srv.shutdown()
        shutil.rmtree(base, ignore_errors=True)
        try:
            canary.unlink()
        except OSError:
            pass


def run(backend: str | None = None) -> int:
    tty = sys.stdout.isatty()
    res = check(backend)
    print(f"llmc doctor · {res['backend']} backend" + (f" ({res['engine']})" if res.get("engine") else ""))
    if res["error"]:
        print("  could not run: " + res["error"])
        return 2
    for x in res["results"]:
        mark = ("\033[32m✓\033[0m" if x["ok"] else "\033[31m✗\033[0m") if tty else ("ok  " if x["ok"] else "FAIL")
        print(f"  {mark} {x['name']}" + (f"  ({x['detail']})" if x["detail"] else ""))
    print("The sandbox holds." if res["ok"] else "Something is not contained. Do not rely on this backend until fixed.")
    return 0 if res["ok"] else 1
