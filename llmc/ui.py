"""The permissions page: a small web server on 127.0.0.1 that only the person at this Mac can use.

It runs on the host, outside every sandbox. Three things keep a sandboxed model away from it: the address carries a
random token that is stored where no sandbox can read (~/.llmc/ui.json); the native sandbox cannot connect to
localhost and the container cannot route to the host unless the person switched that on; and requests are refused
unless they are addressed to 127.0.0.1 itself and carry the token in a header a web page elsewhere cannot set.
"""
from __future__ import annotations

import hmac
import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import __version__, policy, prep, requests_, skills, tools

WEB = Path(__file__).resolve().parent / "web"
STATIC = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/app.css": ("app.css", "text/css; charset=utf-8")}
IDLE_EXIT_S = 8 * 3600

OPTION_TEXT = {
    "protect_git": ("Protect git hooks and config",
                    "In repositories that exist when the sandbox starts, .git/hooks and .git/config are read-only. "
                    "Both run code on your Mac the next time you use git there."),
    "localhost": ("Allow connections to this Mac's localhost",
                  "Off: the sandbox cannot reach servers listening on 127.0.0.1 of this Mac (databases, dev servers, "
                  "this page). In the native backend that includes servers it starts itself."),
    "shared_tmp": ("Share /tmp (native backend)",
                   "Off: the sandbox has a temp folder of its own. On: it can read and write the Mac's /tmp, "
                   "where other programs keep files."),
    "share_login": ("Share your Freehand API keys",
                    "Copies the API keys saved by `freehand login` into the sandbox's own Freehand so it is signed "
                    "in. The model's commands can read them there."),
    "git_identity": ("Share your git name and email",
                     "Commits made inside carry your name. Nothing else of your git config is copied."),
}


class Server:
    def __init__(self) -> None:
        self.token = secrets.token_urlsafe(24)
        self.port = 0
        self.last = time.time()
        self.lock = threading.Lock()
        self.backend_status = {"machine": "checking", "image": False, "checked": 0.0}
        self.build = {"state": "idle", "error": "", "log": ""}
        self.host_path = os.environ.get("PATH", "")

    # ------------------------------------------------------------------------------------------- background

    def refresh_backend(self, force: bool = False) -> None:
        with self.lock:
            if not force and time.time() - self.backend_status["checked"] < 6:
                return
            self.backend_status["checked"] = time.time()

        def work() -> None:
            from . import container
            pol = policy.load()
            m = container.machine_state(pol)
            img = container.image_exists(pol) if m == "ready" else False
            with self.lock:
                self.backend_status.update(machine=m, image=img)
        threading.Thread(target=work, daemon=True).start()

    def start_build(self) -> None:
        with self.lock:
            if self.build["state"] == "building":
                return
            self.build = {"state": "building", "error": "", "log": ""}

        def work() -> None:
            from . import container
            log_path = policy.home() / "logs" / "build.log"
            log_path.parent.mkdir(parents=True, exist_ok=True)
            try:
                pol = policy.load()
                container.ensure_machine(pol, create=True, quiet=True)
                with open(log_path, "w") as log:
                    container.build_image(pol, log=log)
                container.prune()
                result = {"state": "idle", "error": "", "log": ""}
            except Exception as e:                       # shown to the person, whatever it was
                tail = ""
                try:
                    tail = log_path.read_text(errors="replace")[-1500:]
                except OSError:
                    pass
                result = {"state": "failed", "error": str(e), "log": tail}
            with self.lock:
                self.build = result
            self.refresh_backend(force=True)
        threading.Thread(target=work, daemon=True).start()

    # ------------------------------------------------------------------------------------------- reading

    def state(self) -> dict:
        from . import container
        pol = policy.load()
        self.refresh_backend()
        user_home = os.path.realpath(Path.home())
        folders = []
        for f in pol["folders"]:
            try:
                warns = policy.check_grant(f["path"], f["access"])
            except policy.PolicyError as e:
                warns = [str(e)]
            folders.append({"path": f["path"], "access": f["access"], "warnings": warns,
                            "inside": next((g["path"] for g in pol["folders"] if g["path"] != f["path"]
                                            and policy.is_within(f["path"], g["path"])), None)})
        runs = []
        fp = policy.fingerprint(pol)
        try:
            for rf in sorted((policy.home() / "runs").glob("*.json")):
                try:
                    r = json.loads(rf.read_text())
                    os.kill(int(r["pid"]), 0)
                except (OSError, ValueError, KeyError):
                    try:
                        rf.unlink()
                    except OSError:
                        pass
                    continue
                runs.append({"cwd": r.get("cwd", ""), "backend": r.get("backend", ""), "started": r.get("started", 0),
                             "what": " ".join(os.path.basename(a) if i == 0 else a
                                              for i, a in enumerate(r.get("argv") or []))[:80],
                             "stale": r.get("policy") != fp})
        except OSError:
            pass
        try:
            audit = (policy.home() / "audit.log").read_text(errors="replace").splitlines()[-40:][::-1]
        except OSError:
            audit = []
        with self.lock:
            status = dict(self.backend_status)
            build = dict(self.build)
        return {
            "version": __version__, "home": user_home, "llmc_home": str(policy.home()),
            "freehand_home": str(policy.real_freehand_home()), "platform": sys.platform,
            "backend": pol["backend"], "folders": folders,
            "options": [{"id": k, "label": OPTION_TEXT[k][0], "about": OPTION_TEXT[k][1], "on": pol["options"][k]}
                        for k in OPTION_TEXT],
            "skills": skills.listing(pol),
            "env": pol["env"], "login_env": prep.login_env_names() if pol["options"]["share_login"] else [],
            "native": {"available": os.path.exists("/usr/bin/sandbox-exec"), "tools": tools.native_listing(pol),
                       "custom": pol["native"]["custom_tools"],
                       "suggestions": tools.native_suggestions(pol, self.host_path)},
            "container": {"machine": status["machine"], "image": status["image"], "build": build,
                          "engine": container.engine(pol), "engine_setting": pol["container"]["engine"],
                          "engines": container.installed(),
                          "tools": tools.container_listing(pol), "packages": pol["container"]["packages"],
                          "base": tools.CONTAINER_BASE_APT},
            "requests": requests_.pending(), "runs": runs, "audit": audit,
        }

    def preview(self, backend: str) -> str:
        pol = policy.load()
        cwd = next((f["path"] for f in pol["folders"] if f["access"] == "rw"), os.path.realpath(Path.home()))
        if backend == "native":
            from . import native
            inst = prep.freehand_install()
            return native.build(pol, cwd, dict(os.environ), extra_ro=inst["roots"] if inst else [],
                                no_write=prep.host_code())[0]
        from . import container
        cmd, _ = container.run_args(pol, cwd, ["freehand"], dict(os.environ), prep.dirs("container"), tty=True)
        lines, cur = [], ""
        for a in cmd:                                   # one option per line reads better than one long line
            if a.startswith("-") and cur:
                lines.append(cur)
                cur = a
            else:
                cur = (cur + " " + a).strip()
        lines.append(cur)
        return "# ---- image\n" + container.containerfile(pol) + "\n# ---- command\n" + " \\\n  ".join(lines) + "\n"

    # ------------------------------------------------------------------------------------------- changing

    def act(self, name: str, a: dict) -> dict:
        who = "ui"
        if name == "folder":
            access = str(a.get("access"))
            path = policy.norm(str(a.get("path", "")))
            policy.check_grant(path, access)
            with policy.edit(who, f"{'block' if access == 'none' else 'grant ' + access} {path}") as p:
                path, warns = policy.set_folder(p, path, access)
            return {"path": path, "warnings": warns}
        if name == "folder-remove":
            path = policy.norm(str(a.get("path", "")))
            with policy.edit(who, f"forget {path}") as p:
                policy.remove_folder(p, path)
            return {}
        if name == "backend":
            if a.get("name") not in policy.BACKENDS:
                raise policy.PolicyError("Unknown backend.")
            with policy.edit(who, f"backend {a['name']}") as p:
                p["backend"] = a["name"]
            return {}
        if name == "engine":
            if a.get("name") not in policy.ENGINES:
                raise policy.PolicyError("Unknown container engine.")
            with policy.edit(who, f"engine {a['name']}") as p:
                p["container"]["engine"] = a["name"]
            with self.lock:
                self.backend_status.update(machine="checking", image=False)
            self.refresh_backend(force=True)
            return {}
        if name == "option":
            if a.get("id") not in policy.DEFAULT["options"]:
                raise policy.PolicyError("Unknown switch.")
            with policy.edit(who, f"option {a['id']} {'on' if a.get('on') else 'off'}") as p:
                p["options"][a["id"]] = bool(a.get("on"))
            return {}
        if name == "tool":
            b, tid = a.get("backend"), a.get("id")
            known = [t["id"] for t in (tools.NATIVE_KNOWN if b == "native" else tools.CONTAINER_TOOLS)]
            if b not in policy.BACKENDS or tid not in known:
                raise policy.PolicyError("Unknown tool.")
            with policy.edit(who, f"tool {b}/{tid} {'on' if a.get('on') else 'off'}") as p:
                p[b]["tools"][tid] = bool(a.get("on"))
            return {}
        if name == "custom-tool":
            path = policy.norm(str(a.get("path", "")))
            if a.get("remove"):
                with policy.edit(who, f"custom tool remove {path}") as p:
                    p["native"]["custom_tools"] = [c for c in p["native"]["custom_tools"] if c["path"] != path]
                return {}
            warns = policy.check_grant(path, "ro")
            if not os.path.isdir(path):
                raise policy.PolicyError(f"{path} is not a folder.")
            with policy.edit(who, f"custom tool {path} {'on' if a.get('on', True) else 'off'}") as p:
                p["native"]["custom_tools"] = [c for c in p["native"]["custom_tools"] if c["path"] != path] \
                    + [{"path": path, "enabled": bool(a.get("on", True))}]
            return {"warnings": warns}
        if name == "package":
            n = str(a.get("name", "")).strip().lower()
            if not policy.package_ok(n):
                raise policy.PolicyError("That is not a Debian package name (letters, digits, + - . only).")
            with policy.edit(who, f"package {'remove' if a.get('remove') else 'add'} {n}") as p:
                cur = set(p["container"]["packages"])
                p["container"]["packages"] = sorted(cur - {n} if a.get("remove") else cur | {n})
            return {}
        if name == "skill":
            if a.get("remove"):
                path = policy.norm(str(a.get("path", "")))
                with policy.edit(who, f"skill remove {path}") as p:
                    p["skills"] = [s for s in p["skills"] if s != path]
                return {}
            path = skills.check(str(a.get("path", "")))
            with policy.edit(who, f"skill add {path}") as p:
                p["skills"] = sorted(set(p["skills"]) | {path})
            return {"path": path}
        if name == "env":
            n = str(a.get("name", "")).strip()
            if not policy._env_name_ok(n):
                raise policy.PolicyError("That is not a variable name.")
            with policy.edit(who, f"env {'remove' if a.get('remove') else 'add'} {n}") as p:
                cur = set(p["env"])
                p["env"] = sorted(cur - {n} if a.get("remove") else cur | {n})
            return {"set": n in os.environ}
        if name == "request":
            return {"result": requests_.resolve(str(a.get("id", "")), str(a.get("action", "")), who)}
        if name == "pick":
            return {"path": pick_folder()}
        if name == "build":
            self.start_build()
            return {}
        if name == "doctor":
            from . import doctor
            b = a.get("backend")
            return doctor.check(b if b in policy.BACKENDS else None)
        if name == "quit":
            threading.Thread(target=lambda: (time.sleep(0.3), os.kill(os.getpid(), signal.SIGTERM)),
                             daemon=True).start()
            return {}
        raise policy.PolicyError("Unknown action.")


def pick_folder() -> str | None:
    """The Mac's own folder chooser, shown by the host. None when the person cancels."""
    if sys.platform.startswith("linux"):
        # The desktop's own chooser when there is one (zenity: GNOME and others, kdialog: KDE).
        for argv in (["zenity", "--file-selection", "--directory", "--title=Choose a folder the sandbox may use"],
                     ["kdialog", "--getexistingdirectory", os.path.expanduser("~")]):
            if shutil.which(argv[0]):
                try:
                    r = subprocess.run(argv, capture_output=True, text=True, timeout=300)
                except subprocess.TimeoutExpired:
                    return None
                return r.stdout.strip() or None if r.returncode == 0 else None
        raise policy.PolicyError("No folder chooser found (zenity or kdialog); type the path instead.")
    if sys.platform != "darwin":
        raise policy.PolicyError("The folder chooser needs macOS or Linux; type the path instead.")
    script = ('tell application "System Events" to activate\n'
              'tell application "System Events" to set f to choose folder with prompt '
              '"Choose a folder the sandbox may use"\nPOSIX path of f')
    try:
        r = subprocess.run(["osascript", "-e", script], capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        return None
    if r.returncode != 0:
        # Without permission to drive System Events, fall back to osascript's own dialog (may open behind windows).
        if "-128" in r.stderr:
            return None
        r = subprocess.run(["osascript", "-e", 'POSIX path of (choose folder with prompt '
                            '"Choose a folder the sandbox may use")'], capture_output=True, text=True, timeout=300)
        if r.returncode != 0:
            return None
    return r.stdout.strip() or None


def make_handler(srv: Server):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "llmc"

        def log_message(self, *a) -> None:
            pass

        def _send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, obj) -> None:
            self._send(code, json.dumps(obj).encode(), "application/json")

        def _guard(self, api: bool) -> bool:
            srv.last = time.time()
            host = (self.headers.get("Host") or "").lower()
            if host not in (f"127.0.0.1:{srv.port}", f"localhost:{srv.port}"):
                self._json(403, {"error": "This page answers only on 127.0.0.1."})
                return False
            origin = self.headers.get("Origin")
            if origin and origin.lower() not in (f"http://127.0.0.1:{srv.port}", f"http://localhost:{srv.port}"):
                self._json(403, {"error": "Cross-site request refused."})
                return False
            if api and not hmac.compare_digest((self.headers.get("X-LLMC-Token") or "").encode(), srv.token.encode()):
                self._json(401, {"error": "Open this page from `llmc ui`: the address it gives carries the key."})
                return False
            return True

        def do_GET(self) -> None:
            u = urlparse(self.path)
            if u.path == "/favicon.ico":
                self._send(204, b"", "image/x-icon")
                return
            if u.path in STATIC:
                if not self._guard(False):
                    return
                name, ctype = STATIC[u.path]
                self._send(200, (WEB / name).read_bytes(), ctype)
                return
            if not self._guard(True):
                return
            try:
                if u.path == "/api/state":
                    self._json(200, srv.state())
                elif u.path == "/api/preview":
                    b = (parse_qs(u.query).get("backend") or [""])[0]
                    self._json(200, {"text": srv.preview(b if b in policy.BACKENDS else policy.load()["backend"])})
                elif u.path == "/api/ping":
                    self._json(200, {"ok": True})
                else:
                    self._json(404, {"error": "Not found."})
            except policy.PolicyError as e:
                self._json(400, {"error": str(e)})
            except Exception as e:
                self._json(500, {"error": f"{type(e).__name__}: {e}"})

        def do_POST(self) -> None:
            if not self._guard(True):
                return
            u = urlparse(self.path)
            if not u.path.startswith("/api/") or "json" not in (self.headers.get("Content-Type") or ""):
                self._json(400, {"error": "Bad request."})
                return
            try:
                n = int(self.headers.get("Content-Length") or 0)
                if n > 65536:
                    raise ValueError("too large")
                body = json.loads(self.rfile.read(n) or b"{}")
                if not isinstance(body, dict):
                    raise ValueError("not an object")
            except ValueError:
                self._json(400, {"error": "Bad request."})
                return
            try:
                self._json(200, srv.act(u.path[5:], body))
            except policy.PolicyError as e:
                self._json(400, {"error": str(e)})
            except Exception as e:
                self._json(500, {"error": f"{type(e).__name__}: {e}"})
    return H


def info_path() -> Path:
    return policy.home() / "ui.json"


def running() -> dict | None:
    """The page's server, if one is up: {"pid", "port", "token"}."""
    try:
        info = json.loads(info_path().read_text())
        os.kill(int(info["pid"]), 0)
        req = urllib.request.Request(f"http://127.0.0.1:{int(info['port'])}/api/ping",
                                     headers={"X-LLMC-Token": info["token"]})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=3) as r:
            return info if r.status == 200 else None
    except (OSError, ValueError, KeyError):
        return None


def address(info: dict) -> str:
    # The key rides in the fragment: browsers do not send that part to any server or put it in a Referer.
    return f"http://127.0.0.1:{info['port']}/#key={info['token']}"


def serve_foreground(port: int) -> int:
    srv = Server()
    httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(srv))
    httpd.daemon_threads = True
    srv.port = httpd.server_address[1]
    policy.home().mkdir(parents=True, exist_ok=True)
    fd = os.open(info_path(), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"pid": os.getpid(), "port": srv.port, "token": srv.token, "started": time.time()}, f)

    def idle() -> None:
        while True:
            time.sleep(60)
            if time.time() - srv.last > IDLE_EXIT_S:
                os._exit(0)
    threading.Thread(target=idle, daemon=True).start()
    def stop(*_) -> None:
        try:
            info_path().unlink()
        except OSError:
            pass
        os._exit(0)
    signal.signal(signal.SIGTERM, stop)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        try:
            info_path().unlink()
        except OSError:
            pass
    return 0


def serve(port: int = 0, open_browser: bool = True, foreground: bool = False, stop: bool = False) -> int:
    info = running()
    if stop:
        if info:
            try:
                os.kill(int(info["pid"]), signal.SIGTERM)
            except OSError:
                pass
            print("llmc: the permissions page is stopped.", file=sys.stderr)
        else:
            print("llmc: the permissions page was not running.", file=sys.stderr)
        return 0
    if foreground:
        if info:
            print(address(info))
            return 0
        return serve_foreground(port)
    if not info:
        logs = policy.home() / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        with open(logs / "ui.log", "a") as log:
            subprocess.Popen([sys.executable, "-m", "llmc", "ui", "--foreground", "--port", str(port)],
                             stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True, cwd="/",
                             env={**os.environ, "PYTHONPATH": os.pathsep.join(
                                 [str(policy.source_root().parent)] + [p for p in [os.environ.get("PYTHONPATH")] if p])})
        for _ in range(50):
            time.sleep(0.1)
            info = running()
            if info:
                break
        if not info:
            print(f"llmc: the permissions page did not start; see {logs / 'ui.log'}", file=sys.stderr)
            return 1
    url = address(info)
    if open_browser:
        webbrowser.open(url)
        print("llmc: the permissions page is open in your browser. Stop it with:  llmc ui --stop", file=sys.stderr)
    print(url)
    return 0
