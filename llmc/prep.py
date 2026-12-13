"""Prepare what the sandbox owns: its home, its Freehand home, its temp folder and the request outbox.

Everything here is written by the host before a sandbox starts. Whatever the sandbox writes back is read as data
only (JSON parsed, text shown escaped); nothing under ~/.llmc/sandbox is ever executed by the host.

The sandbox can write these folders, so it can leave a link under any name in them. The host therefore never goes
there by path: it opens each folder step by step without following links (owned) and reads, writes and removes
relative to that. A link is replaced or left unread, never followed to the person's files.
"""
from __future__ import annotations

import contextlib
import errno
import functools
import json
import os
import shutil
import stat
import subprocess
from pathlib import Path

from . import policy

REQUEST_SCRIPT = r'''#!/bin/sh
# Ask the person outside the sandbox for access to a folder. They decide in the llmc UI; nothing here can grant it.
case "$1" in rw|ro) ;; *) echo "usage: llmc-request rw|ro PATH [why you need it]" >&2; exit 2;; esac
[ -n "$2" ] || { echo "usage: llmc-request rw|ro PATH [why you need it]" >&2; exit 2; }
access=$1; path=$2; shift 2
f="$LLMC_REQUESTS/$(date +%s)-$$.req"
{ printf '%s\n%s\n' "$access" "$path"; printf '%s\n' "$*"; } > "$f.tmp" && mv "$f.tmp" "$f" \
  && echo "Request filed. A person has to approve it in the llmc UI, and it takes effect when the sandbox is restarted."
'''

# The parts of the person's real Freehand settings that say which model to talk to. Hooks, MCP servers and trust
# answers are host matters and stay out.
MODEL_KEYS = ("provider", "model", "reasoning_effort", "api_base", "api_key_env", "auth", "gateway", "service_tier",
              "connections", "active_connection", "request_extra")


def dirs(backend: str) -> dict[str, Path]:
    root = policy.sandbox_root()
    return {"root": root, "home": root / f"home-{backend}", "freehand": root / "freehand", "tmp": root / "tmp",
            "requests": root / "requests", "bin": root / "bin"}


def _read_json(path: Path) -> dict:
    try:
        d = json.loads(path.read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_json(path: Path, data: dict, mode: int = 0o600) -> None:
    tmp = path.with_name(path.name + ".llmc-tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=1)
    os.replace(tmp, path)


_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC


def clear(name: str, fd: int) -> None:
    """Remove what is called *name* in the folder *fd*: a file, a link (not what it points at) or a whole folder."""
    try:
        os.unlink(name, dir_fd=fd)
        return
    except FileNotFoundError:
        return
    except OSError:
        pass                                               # a folder: emptied the same way, then removed
    sub = os.open(name, _DIR | os.O_NOFOLLOW, dir_fd=fd)
    try:
        for entry in os.listdir(sub):
            clear(entry, sub)
    finally:
        os.close(sub)
    os.rmdir(name, dir_fd=fd)


def open_dir(name: str, fd: int, repair: bool = True) -> int:
    """The folder *name* inside the folder *fd*, opened without following a link. With *repair*, a missing one is
    made and a link or file found under the name is removed first; without, either is an error."""
    for _ in range(5):
        try:
            return os.open(name, _DIR | os.O_NOFOLLOW, dir_fd=fd)
        except FileNotFoundError:
            if not repair:
                raise
            with contextlib.suppress(FileExistsError):
                os.mkdir(name, dir_fd=fd)
        except OSError as e:
            if not repair or e.errno not in (errno.ELOOP, errno.ENOTDIR):
                raise
            clear(name, fd)
    raise OSError(errno.ELOOP, "is being replaced while llmc prepares it", name)


@contextlib.contextmanager
def owned(*names: str, repair: bool = True):
    """A folder of the sandbox's, owned("freehand", "skills"), as a descriptor reached from ~/.llmc (which no
    sandbox can write) one step at a time, no step through a link."""
    if repair:
        policy.home().mkdir(parents=True, exist_ok=True)
    fd = os.open(policy.home(), _DIR)
    try:
        for name in (policy.sandbox_root().name,) + names:
            nxt = open_dir(name, fd, repair)
            os.close(fd)
            fd = nxt
        yield fd
    finally:
        os.close(fd)


def read_file(name: str, fd: int, limit: int = 4_000_000) -> bytes | None:
    """A regular file in the folder *fd*, as data. A link, a pipe or a folder under that name is not read."""
    try:
        f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(f).st_mode):
            return None
        with os.fdopen(os.dup(f), "rb") as fh:
            return fh.read(limit)
    except OSError:
        return None
    finally:
        os.close(f)


def write_file(name: str, fd: int, data: bytes, mode: int = 0o644) -> None:
    """Put a new file under *name* in the folder *fd*. It is written under another name, created only if nothing
    has that name, and renamed into place: a link left under either name is replaced, not written through.
    A file that already is what it should be stays: the container sees these folders through a cache, and a file
    just replaced can be missing in there for a second."""
    try:
        if read_file(name, fd, len(data) + 1) == data \
                and stat.S_IMODE(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode) == mode:
            return
    except OSError:
        pass
    tmp = f"{name}.llmc-{os.getpid()}"
    clear(tmp, fd)
    f = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=fd)
    with os.fdopen(f, "wb") as fh:
        fh.write(data)
        os.fchmod(f, mode)
    try:
        os.replace(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
    except OSError:                                        # a folder is in the way
        clear(name, fd)
        os.replace(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)


def _json(raw: bytes | None) -> dict:
    try:
        d = json.loads(raw) if raw else {}
        return d if isinstance(d, dict) else {}
    except ValueError:
        return {}


def prepare(pol: dict, backend: str, cwd: str) -> dict[str, Path]:
    d = dirs(backend)
    policy.home().mkdir(parents=True, exist_ok=True)
    os.chmod(policy.home(), 0o700)
    # Every folder of either backend exists as a folder from the first start on, so none of the names is free for
    # a sandbox to take (the macOS sandbox is refused removing them, the container has them as mount points).
    for name in sorted({p.name for b in policy.BACKENDS for k, p in dirs(b).items() if k != "root"}):
        with owned(name):
            pass
    with owned(d["tmp"].name) as fd:
        _sweep_tmp(fd)
    with owned(d["bin"].name) as fd:
        write_file("llmc-request", fd, REQUEST_SCRIPT.encode(), 0o755)
    with owned(d["freehand"].name) as fd:
        _freehand_home(pol, backend, cwd, d, fd)
    if pol["options"]["git_identity"]:
        lines = []
        for key in ("user.name", "user.email"):
            try:
                v = subprocess.run(["git", "config", "--global", "--get", key], capture_output=True, text=True,
                                   timeout=5).stdout.strip()
            except (OSError, subprocess.SubprocessError):
                v = ""
            if v and "\n" not in v:
                lines.append(f"\t{key.split('.')[1]} = {v}")
        with owned(d["home"].name) as fd:
            try:
                os.stat(".gitconfig", dir_fd=fd, follow_symlinks=False)
            except OSError:                                # nothing of that name yet; afterwards it is the sandbox's
                if lines:
                    write_file(".gitconfig", fd, ("[user]\n" + "\n".join(lines)
                                                  + "\n[init]\n\tdefaultBranch = main\n").encode())
    return d


def _freehand_home(pol: dict, backend: str, cwd: str, d: dict[str, Path], fd: int) -> None:
    """Sign-in, settings and instructions of the sandbox's own Freehand; *fd* is its home."""
    real = policy.real_freehand_home()
    # Sign-in: the API keys only. The ChatGPT sign-in (accounts) holds refresh tokens and stays on the host.
    if pol["options"]["share_login"]:
        keys = _read_json(real / "auth.json").get("api_keys")
        if isinstance(keys, dict) and keys:
            mine = _json(read_file("auth.json", fd))
            merged = dict(mine["api_keys"]) if isinstance(mine.get("api_keys"), dict) else {}
            merged.update({k: v for k, v in keys.items() if isinstance(k, str) and isinstance(v, str)})
            if merged != mine.get("api_keys"):
                mine.setdefault("active", None)
                mine.setdefault("accounts", {})
                mine["api_keys"] = merged
                write_file("auth.json", fd, json.dumps(mine, indent=1).encode(), 0o600)
    # Settings: on first use, start from the person's model choice; afterwards the sandbox's copy is its own.
    raw = read_file("config.json", fd)
    cfg = _json(raw)
    changed = False
    if raw is None:
        host_cfg = _read_json(real / "config.json")
        cfg = {k: host_cfg[k] for k in MODEL_KEYS if k in host_cfg}
        changed = True
        # The host answered "do you trust this folder" already; carry that one answer over.
        if (host_cfg.get("projects") or {}).get(cwd) == "trusted":
            cfg.setdefault("projects", {})[cwd] = "trusted"
    elif cwd not in (cfg.get("projects") or {}):
        if (_read_json(real / "config.json").get("projects") or {}).get(cwd) == "trusted":
            cfg.setdefault("projects", {})[cwd] = "trusted"
            changed = True
    if changed:
        write_file("config.json", fd, json.dumps(cfg, indent=1).encode())

    notes = sandbox_notes(pol, backend, d)
    own = real / "AGENTS.md"
    try:
        if own.is_file() and own.stat().st_size < 200_000:
            notes += "\n\n" + own.read_text(errors="replace")
    except OSError:
        pass
    write_file("AGENTS.md", fd, notes.encode())


def _sweep_tmp(fd: int, days: float = 3) -> None:
    """The sandbox's temp folder (*fd*) is never emptied by the system; drop what has not been touched for a few
    days."""
    import time
    cutoff = time.time() - days * 86400
    try:
        names = os.listdir(fd)
    except OSError:
        return
    for name in names:
        try:
            if os.stat(name, dir_fd=fd, follow_symlinks=False).st_mtime < cutoff:
                clear(name, fd)
        except OSError:
            pass


def sandbox_notes(pol: dict, backend: str, d: dict[str, Path]) -> str:
    """What the model is told about where it is. Short: the rules are enforced outside, this only saves it guessing."""
    rw = [f["path"] for f in pol["folders"] if f["access"] == "rw"]
    ro = [f["path"] for f in pol["folders"] if f["access"] == "ro"]
    no = [f["path"] for f in pol["folders"] if f["access"] == "none"]
    o = pol["options"]
    L = ["# Sandbox", "",
         f"You are running inside a sandbox (llmc, {backend} backend) that a person controls from outside. "
         "It limits which folders your commands can see. Paths not listed here do not exist for you or return "
         "\"Operation not permitted\"; that is the sandbox, not a bug to work around.", ""]
    L.append("- Read and write: " + (", ".join(rw) if rw else "(no project folders)"))
    if ro:
        L.append("- Read only: " + ", ".join(ro))
    if no:
        L.append("- Blocked inside the above: " + ", ".join(no))
    L.append(f"- Your home is {d['home']} (`$HOME`); it persists between sessions. It is not the person's home.")
    if backend == "native":
        L.append(f"- Temporary files: `$TMPDIR` ({d['tmp']})." + ("" if o["shared_tmp"] else " /tmp is not writable."))
        L.append("- Programs come from this Mac (read-only). You cannot install system-wide; install into `$HOME` "
                 "or the project (venv, npm, go install).")
        if not o["localhost"]:
            L.append("- Network: the internet is reachable; connections to localhost are blocked, including to "
                     "servers you start yourself.")
    else:
        L.append("- This is a Linux container (Debian), not the person's own machine. `apt-get install` works but is gone "
                 "when the session ends; packages that should stay are added by the person in the llmc UI.")
        if not o["localhost"]:
            L.append("- Network: the internet is reachable; services on the person's own machine (host.containers.internal, "
                     "host.docker.internal) are not.")
    if o["protect_git"]:
        L.append("- In repositories that existed when the sandbox started, `.git/hooks` and `.git/config` are "
                 "read-only. Commits, branches and everything else work.")
    L.append("- There are no SSH keys or git credentials here: commit, and leave pushing to the person.")
    L.append("- If the task needs a folder you cannot reach, run `llmc-request rw|ro PATH \"why\"` and tell the "
             "person. They approve it outside; it applies after the sandbox is restarted.")
    return "\n".join(L) + "\n"


def base_env(pol: dict, d: dict[str, Path], host_env: dict[str, str]) -> dict[str, str]:
    """The sandbox's environment, built up from nothing: the host's variables are not inherited, only the harmless
    terminal ones and the names the person listed."""
    env = {}
    for k in ("TERM", "COLORTERM", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TERM_PROGRAM", "TERM_PROGRAM_VERSION",
              "NO_COLOR", "FORCE_COLOR", "COLUMNS", "LINES"):
        if host_env.get(k):
            env[k] = host_env[k]
    env.setdefault("TERM", "xterm-256color")
    env.setdefault("LANG", "en_US.UTF-8")
    names = list(pol["env"])
    if pol["options"]["share_login"]:
        names += login_env_names()
    for k in names:
        if k in host_env:
            env[k] = host_env[k]
    env.update({"HOME": str(d["home"]), "FREEHAND_HOME": str(d["freehand"]), "LLMC_REQUESTS": str(d["requests"]),
                "LLMC_SANDBOX": "1"})
    return env


def login_env_names() -> list[str]:
    """The variables Freehand signs requests with: the usual two keys, the workspace, and any key variable the
    person's settings name."""
    names = ["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_WORKSPACE_ID"]
    cfg = _read_json(policy.real_freehand_home() / "config.json")
    for c in [cfg] + [v.get("config") for v in (cfg.get("connections") or {}).values() if isinstance(v, dict)]:
        if isinstance(c, dict) and isinstance(c.get("api_key_env"), str) and policy._env_name_ok(c["api_key_env"]):
            names.append(c["api_key_env"])
    return sorted(set(names))


def git_repos(pol: dict, limit: int = 200, depth: int = 3) -> tuple[list[tuple[str, str]], bool]:
    """(grant root, repository) for the repositories inside read-write folders, to a small depth: the ones whose
    hooks and config are held read-only. The flag says the search stopped at *limit*."""
    skip = {"node_modules", ".venv", "venv", "vendor", "target", "dist", "build", "__pycache__", "Pods", ".git"}
    found: list[tuple[str, str]] = []
    for f in pol["folders"]:
        if f["access"] != "rw" or not os.path.isdir(f["path"]):
            continue
        stack = [(f["path"], 0)]
        while stack:
            cur, lvl = stack.pop()
            if policy.effective(pol, cur) != "rw":
                continue
            if os.path.isdir(os.path.join(cur, ".git")):
                found.append((f["path"], cur))
                if len(found) >= limit:
                    return found, True
            if lvl >= depth:
                continue
            try:
                with os.scandir(cur) as it:
                    for e in it:
                        if e.name not in skip and not e.name.startswith(".") and e.is_dir(follow_symlinks=False):
                            stack.append((e.path, lvl + 1))
            except OSError:
                pass
    return sorted(set(found)), False


def git_protected(repo: str) -> list[str]:
    """The paths of one repository that run code on the host when the person uses git there."""
    g = os.path.join(repo, ".git")
    out = [os.path.join(g, "hooks"), os.path.join(g, "config")]
    mods = os.path.join(g, "modules")
    if os.path.isdir(mods):
        for root, dirnames, files in os.walk(mods):
            if root.count(os.sep) - mods.count(os.sep) > 4:
                dirnames[:] = []
                continue
            if "config" in files and "HEAD" in files:
                out += [os.path.join(root, "hooks"), os.path.join(root, "config")]
    return out


@functools.lru_cache(maxsize=1)
def freehand_install() -> dict | None:
    """Where Freehand is installed on the host: its launcher, its environment, the Python underneath and the
    package itself (somewhere else when it is an editable install)."""
    exe = shutil.which("freehand")
    if not exe:
        return None
    real = os.path.realpath(exe)
    roots = {os.path.dirname(real)}
    version, source = "", None
    try:
        first = open(real, "rb").readline().decode(errors="replace").strip()
    except OSError:
        first = ""
    if first.startswith("#!"):
        py = first[2:].strip().split()[0]
        try:
            out = subprocess.run([py, "-c", "import sys,os,freehand;from importlib.metadata import version as v;"
                                  "print(sys.prefix);print(sys.base_prefix);"
                                  "print(os.path.dirname(os.path.dirname(os.path.realpath(freehand.__file__))));"
                                  "print(v('freehand-ai'));"
                                  "from importlib.metadata import distribution as d;"
                                  "print(d('freehand-ai').read_text('direct_url.json') or '')"],
                                 capture_output=True, text=True, timeout=30).stdout.split("\n")
            roots.update(os.path.realpath(x) for x in out[:3] if x)
            version = out[3].strip() if len(out) > 3 else ""
            url = json.loads(out[4]).get("url", "") if len(out) > 4 and out[4].startswith("{") else ""
            if url.startswith("file://"):
                from urllib.parse import unquote, urlparse
                src = unquote(urlparse(url).path)
                if os.path.isfile(os.path.join(src, "pyproject.toml")):
                    source = os.path.realpath(src)
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
    return {"exe": exe, "roots": sorted(roots), "version": version, "source": source}


def host_code() -> list[str]:
    """Code the person runs outside the sandbox: llmc itself and their Freehand. A sandbox never gets to write
    it, wherever the folder list puts it, or the next unsandboxed start would run what the model wrote."""
    out = [str(policy.source_root())]
    inst = freehand_install()
    if inst:
        out += inst["roots"]
    return out
