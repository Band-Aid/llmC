"""The policy: which folders the sandbox may touch, which tools it gets, and a few switches.

The policy file lives in ~/.llmc/policy.json on the host. No sandbox is ever given access to it: every path under
~/.llmc except ~/.llmc/sandbox is refused as a grant and denied again in the generated sandbox rules.
"""
from __future__ import annotations

import contextlib
import copy
import fcntl
import json
import os
import time
from pathlib import Path

ACCESS = ("rw", "ro", "none")
BACKENDS = ("container", "native")
ENGINES = ("auto", "podman", "docker")       # what runs the container; auto: podman if installed, else docker

DEFAULT = {
    "version": 1,
    "backend": "container",
    "folders": [],                       # [{"path": "/abs/real/path", "access": "rw"|"ro"|"none"}]
    "options": {
        "protect_git": True,             # .git/hooks and .git/config stay read-only inside read-write folders
        "shared_tmp": False,             # native: the machine's /tmp is visible (the container has its own)
        "localhost": False,              # may connect to services listening on this Mac's localhost
        "share_login": True,             # copy the API keys of ~/.freehand/auth.json into the sandbox's Freehand
        "git_identity": True,            # copy user.name / user.email (nothing else) from your git config
    },
    "env": [],                           # names of host environment variables handed to the sandbox
    "skills": [],                        # folders (a skill, or a folder of skills) copied into the sandbox's Freehand
    "native": {"tools": {}, "custom_tools": []},      # tools: {id: bool}; custom_tools: [{"path":..., "enabled":...}]
    "container": {"engine": "auto", "tools": {}, "packages": []},   # packages: extra apt package names
}

# Never grantable, whatever the UI or CLI is asked: the sandbox manager's own state and the real Freehand home.
# (Hooks in ~/.freehand/config.json run on the host; auth.json holds every saved credential.)
SENSITIVE = (".ssh", ".aws", ".azure", ".gnupg", ".kube", ".docker", ".netrc", ".npmrc", ".config", ".claude",
             ".claude.json", ".codex", ".copilot", "Library", ".zshrc", ".zshenv", ".zprofile", ".bashrc",
             ".bash_profile", ".profile", ".gitconfig", ".local", ".zsh_history", ".bash_history")


class PolicyError(ValueError):
    """A change the policy refuses. The message is shown to the person as is."""


def home() -> Path:
    return Path(os.path.realpath(os.environ.get("LLMC_HOME") or (Path.home() / ".llmc")))


def sandbox_root() -> Path:
    """The one part of ~/.llmc a sandbox can write: its own home, Freehand home, temp and request outbox."""
    return home() / "sandbox"


def policy_path() -> Path:
    return home() / "policy.json"


def real_freehand_home() -> Path:
    return Path(os.path.realpath(os.environ.get("LLMC_REAL_FREEHAND_HOME") or (Path.home() / ".freehand")))


def source_root() -> Path:
    """Where this program's code is. A sandbox that could write here would rewrite its own rules for the next run."""
    return Path(os.path.realpath(Path(__file__).resolve().parent))


def norm(path: str | os.PathLike) -> str:
    """Absolute path with symlinks resolved: the form both backends compare against (/tmp is /private/tmp)."""
    p = os.path.expanduser(str(path).strip())
    if not p:
        raise PolicyError("Empty path.")
    if "\0" in p or "\n" in p or "\r" in p:
        raise PolicyError("A path cannot contain line breaks or NUL.")
    return os.path.realpath(os.path.abspath(p))


def is_within(path: str, parent: str) -> bool:
    return path == parent or path.startswith(parent.rstrip("/") + "/")


def check_grant(path: str, access: str) -> list[str]:
    """Refuse a grant that would undo the sandbox; return warnings for one that is merely broad or sensitive."""
    if access not in ACCESS:
        raise PolicyError(f"Access must be one of {', '.join(ACCESS)}.")
    path = norm(path)
    if access == "none":
        return []
    me = os.path.realpath(home())
    fh = str(real_freehand_home())
    user_home = os.path.realpath(Path.home())
    if is_within(path, me) or is_within(me, path):
        raise PolicyError(f"{path} contains or is inside {me}, where the sandbox's own permissions are kept. "
                          "It can never be granted.")
    if is_within(path, fh):
        raise PolicyError(f"{path} is your real Freehand home (sign-in, hooks, sessions). The sandbox has its own; "
                          "this one can never be granted.")
    if is_within(user_home, path):
        raise PolicyError(f"{path} is your home folder or a parent of it. That is everything the sandbox is here to "
                          "keep out; grant the specific folders instead.")
    if path in ("/", "/Users", "/private", "/private/var", "/var", "/etc", "/private/etc", "/System", "/Library",
                "/usr", "/bin", "/sbin", "/opt", "/Applications", "/Volumes", "/dev", "/home", "/root", "/boot", "/proc",
                "/sys", "/lib", "/lib64", "/run", "/mnt", "/media", "/srv", "/snap"):
        raise PolicyError(f"{path} is a system location and cannot be granted.")
    warnings = []
    src = str(source_root().parent)
    if access == "rw" and (is_within(src, path)):
        warnings.append(f"llmc's own code is in {src}; it stays read-only inside the sandbox even though "
                        "the folder around it is read-write.")
    if is_within(path, user_home):
        rel = os.path.relpath(path, user_home)
        top = rel.split(os.sep)[0]
        if top in SENSITIVE:
            warnings.append(f"~/{rel} usually holds credentials or files your shell runs. "
                            "Grant it only if you mean to.")
        elif os.sep not in rel and os.path.isdir(path) and top in ("git", "src", "code", "dev", "projects",
                                                                   "Documents", "Desktop", "Downloads"):
            warnings.append(f"~/{rel} is broad: every project inside becomes visible. Consider granting one project.")
    if not os.path.exists(path):
        warnings.append(f"{path} does not exist yet.")
    return warnings


def _clean(raw: dict) -> dict:
    """A policy with every key present and nothing unexpected, whatever was on disk."""
    p = copy.deepcopy(DEFAULT)
    if not isinstance(raw, dict):
        return p
    if raw.get("backend") in BACKENDS:
        p["backend"] = raw["backend"]
    seen = set()
    for f in raw.get("folders") or []:
        if isinstance(f, dict) and isinstance(f.get("path"), str) and f.get("access") in ACCESS \
                and f["path"].startswith("/") and f["path"] not in seen:
            seen.add(f["path"])
            p["folders"].append({"path": f["path"], "access": f["access"]})
    p["folders"].sort(key=lambda f: f["path"])
    for k, v in (raw.get("options") or {}).items():
        if k in p["options"] and isinstance(v, bool):
            p["options"][k] = v
    p["env"] = sorted({e for e in raw.get("env") or [] if isinstance(e, str) and _env_name_ok(e)})
    p["skills"] = sorted({s for s in raw.get("skills") or [] if isinstance(s, str) and s.startswith("/")
                          and not any(c in s for c in "\0\n\r")})
    for b in ("native", "container"):
        sec = raw.get(b) if isinstance(raw.get(b), dict) else {}
        p[b]["tools"] = {k: bool(v) for k, v in (sec.get("tools") or {}).items() if isinstance(k, str)}
    for c in (raw.get("native") or {}).get("custom_tools") or []:
        if isinstance(c, dict) and isinstance(c.get("path"), str) and c["path"].startswith("/"):
            p["native"]["custom_tools"].append({"path": c["path"], "enabled": bool(c.get("enabled", True))})
    if (raw.get("container") or {}).get("engine") in ENGINES:
        p["container"]["engine"] = raw["container"]["engine"]
    p["container"]["packages"] = sorted({x for x in (raw.get("container") or {}).get("packages") or []
                                         if isinstance(x, str) and package_ok(x)})
    return p


def _env_name_ok(name: str) -> bool:
    return bool(name) and len(name) < 128 and (name[0].isalpha() or name[0] == "_") \
        and all(c.isalnum() or c == "_" for c in name)


def package_ok(name: str) -> bool:
    """A Debian package name: nothing that could be read as an option or shell syntax in the image build."""
    return bool(name) and len(name) < 80 and name[0].isalnum() and all(c.isalnum() or c in "+-." for c in name) \
        and name == name.lower()


def load() -> dict:
    try:
        raw = json.loads(policy_path().read_text())
    except FileNotFoundError:
        raw = {}
    except (OSError, ValueError) as e:
        raise PolicyError(f"{policy_path()} cannot be read ({e}). Fix or remove it; llmc will not guess.") from e
    return _clean(raw)


def _write(p: dict) -> None:
    path = policy_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(p, f, indent=1)
        f.write("\n")
    os.replace(tmp, path)


def audit(who: str, what: str) -> None:
    """One line per change, so a person can see afterwards what was granted, when and from where."""
    try:
        home().mkdir(parents=True, exist_ok=True)
        with open(home() / "audit.log", "a") as f:
            f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')}\t{who}\t{what}\n")
    except OSError:
        pass


@contextlib.contextmanager
def edit(who: str, what: str):
    """Read-modify-write under a lock, so the UI and the CLI cannot lose each other's change."""
    home().mkdir(parents=True, exist_ok=True)
    with open(home() / "policy.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        p = load()
        yield p
        _write(_clean(p))
        audit(who, what)


def set_folder(p: dict, path: str, access: str) -> tuple[str, list[str]]:
    path = norm(path)
    warnings = check_grant(path, access)
    p["folders"] = [f for f in p["folders"] if f["path"] != path] + [{"path": path, "access": access}]
    return path, warnings


def remove_folder(p: dict, path: str) -> bool:
    try:
        path = norm(path)
    except PolicyError:
        return False
    n = len(p["folders"])
    p["folders"] = [f for f in p["folders"] if f["path"] != path and f["path"] != path.rstrip("/")]
    return len(p["folders"]) != n


def effective(p: dict, path: str) -> str:
    """What the folder list says about *path*: the entry with the longest matching prefix decides."""
    path = norm(path)
    best, access = -1, "none"
    for f in p["folders"]:
        if is_within(path, f["path"]) and len(f["path"]) > best:
            best, access = len(f["path"]), f["access"]
    return access


def fingerprint(p: dict) -> str:
    import hashlib
    return hashlib.sha256(json.dumps(p, sort_keys=True).encode()).hexdigest()[:12]
