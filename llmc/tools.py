"""What "tools" means in each backend.

native:    the sandbox runs this Mac's own programs. A tool is a location (Homebrew, nvm, ...) that is made readable
           and put on PATH. The system's own (/usr/bin, /bin, Xcode command line tools) are always there.
container: the sandbox is a Linux image. A tool is a set of packages built into it.
"""
from __future__ import annotations

import os
from pathlib import Path

from . import policy

# Always readable in the native sandbox: the operating system itself. No user data lives here.
SYSTEM_RO = ["/usr", "/bin", "/sbin", "/System", "/Library/Frameworks", "/Library/Developer", "/Library/Apple",
             "/Library/Java", "/Library/Perl", "/Library/Ruby", "/Library/Python", "/private/etc",
             "/private/var/db/timezone", "/private/var/db/xcode_select_link", "/private/var/select",
             "/Library/Preferences/com.apple.security.plist", "/Library/Preferences/com.apple.dt.Xcode.plist",
             "/Library/Preferences/.GlobalPreferences.plist", "/opt/openssl",
             "/private/var/run/resolv.conf", "/Library/Keychains/System.keychain",
             "/private/var/db/mds/system/mdsDirectory.db", "/private/var/db/mds/system/mdsObject.db"]
SYSTEM_BINS = ["/usr/bin", "/bin", "/usr/sbin", "/sbin", "/System/Cryptexes/App/usr/bin", "/Library/Apple/usr/bin"]

# roots: made read-only readable. bins: PATH entries (host PATH entries inside a root are kept too).
# env: host variables the tool needs. hide: paths inside the roots that stay unreadable.
NATIVE_KNOWN = [
    {"id": "usr_local", "label": "/usr/local", "about": "Programs installed by .pkg installers (node, python, go).",
     "roots": ["/usr/local"], "bins": ["/usr/local/bin", "/usr/local/go/bin"], "default": True},
    {"id": "homebrew", "label": "Homebrew", "about": "Everything installed with brew.",
     "roots": ["/opt/homebrew"], "bins": ["/opt/homebrew/bin", "/opt/homebrew/sbin"],
     "env": ["HOMEBREW_PREFIX", "HOMEBREW_CELLAR", "HOMEBREW_REPOSITORY"], "default": True},
    {"id": "user_local", "label": "~/.local/bin", "about": "uv, uv/pipx tools and other per-user installs.",
     "roots": ["~/.local/bin", "~/.local/share/uv", "~/.local/pipx", "~/.local/share/pipx"],
     "bins": ["~/.local/bin"], "default": True},
    {"id": "nvm", "label": "Node via nvm", "about": "The node versions under ~/.nvm.",
     "roots": ["~/.nvm"], "bins": [], "env": ["NVM_DIR", "NVM_BIN", "NVM_INC"], "default": True},
    {"id": "pyenv", "label": "Python via pyenv", "about": "The python versions under ~/.pyenv.",
     "roots": ["~/.pyenv"], "bins": ["~/.pyenv/shims", "~/.pyenv/bin"], "env": ["PYENV_ROOT", "PYENV_SHELL"],
     "default": True},
    {"id": "rbenv", "label": "Ruby via rbenv", "about": "The ruby versions under ~/.rbenv.",
     "roots": ["~/.rbenv"], "bins": ["~/.rbenv/shims", "~/.rbenv/bin"], "env": ["RBENV_SHELL"], "default": True},
    {"id": "cargo", "label": "Rust (cargo, rustup)", "about": "~/.cargo and ~/.rustup, without cargo's credentials.",
     "roots": ["~/.cargo", "~/.rustup"], "bins": ["~/.cargo/bin"], "env": ["RUSTUP_HOME", "CARGO_HOME"],
     "hide": ["~/.cargo/credentials", "~/.cargo/credentials.toml"], "default": True},
    {"id": "go_bin", "label": "Go programs (~/go/bin)", "about": "Programs installed with go install.",
     "roots": ["~/go/bin"], "bins": ["~/go/bin"], "default": True},
    {"id": "xcode", "label": "Xcode", "about": "The full Xcode toolchain (swift, simulators' SDKs).",
     "roots": ["/Applications/Xcode.app"], "bins": [], "env": ["DEVELOPER_DIR"], "default": True},
    {"id": "podman", "label": "Podman CLI", "about": "The podman program. Its socket stays unreachable, so it "
     "cannot start containers; off unless you need the binary.", "roots": ["/opt/podman"], "bins": ["/opt/podman/bin"],
     "default": False},
]

CONTAINER_BASE_APT = ["git", "curl", "ca-certificates", "ripgrep", "jq", "less", "procps", "iproute2", "unzip", "zip",
                      "patch", "file", "make", "tree", "xz-utils"]
CONTAINER_TOOLS = [
    {"id": "node", "label": "Node.js + npm", "about": "nodejs and npm from Debian.", "apt": ["nodejs", "npm"],
     "default": True},
    {"id": "uv", "label": "uv", "about": "Fast Python package and project manager.", "pip": ["uv"], "default": True},
    {"id": "build", "label": "C/C++ toolchain", "about": "gcc, g++, make, pkg-config.",
     "apt": ["build-essential", "pkg-config"], "default": False},
    {"id": "go", "label": "Go", "about": "The Go toolchain from Debian.", "apt": ["golang-go"], "default": False},
    {"id": "rust", "label": "Rust", "about": "rustc and cargo from Debian.", "apt": ["cargo"], "default": False},
    {"id": "java", "label": "Java (JDK)", "about": "Headless OpenJDK.", "apt": ["default-jdk-headless"],
     "default": False},
    {"id": "gh", "label": "GitHub CLI", "about": "gh, signed out: it has no token unless you pass one in.",
     "apt": ["gh"], "default": False},
    {"id": "sqlite", "label": "SQLite", "about": "The sqlite3 shell.", "apt": ["sqlite3"], "default": False},
]


def _x(p: str) -> str:
    return os.path.realpath(os.path.expanduser(p))


def native_enabled(pol: dict) -> list[dict]:
    """The native tool locations switched on and present on this machine, known ones first, then the person's own."""
    out = []
    state = pol["native"]["tools"]
    for t in NATIVE_KNOWN:
        roots = [_x(r) for r in t["roots"] if os.path.exists(_x(r))]
        if roots and state.get(t["id"], t["default"]):
            out.append({"id": t["id"], "roots": roots, "bins": [_x(b) for b in t["bins"]],
                        "env": t.get("env", []), "hide": [_x(h) for h in t.get("hide", [])]})
    for c in pol["native"]["custom_tools"]:
        if c["enabled"] and os.path.exists(c["path"]):
            b = os.path.join(c["path"], "bin")
            out.append({"id": c["path"], "roots": [c["path"]], "bins": [b] if os.path.isdir(b) else [c["path"]],
                        "env": [], "hide": []})
    return out


def native_listing(pol: dict) -> list[dict]:
    """Every known native tool location for the UI: whether it exists here and whether it is on."""
    state = pol["native"]["tools"]
    rows = []
    for t in NATIVE_KNOWN:
        present = any(os.path.exists(_x(r)) for r in t["roots"])
        rows.append({"id": t["id"], "label": t["label"], "about": t["about"], "present": present,
                     "enabled": bool(state.get(t["id"], t["default"])), "paths": t["roots"]})
    return rows


def native_suggestions(pol: dict, host_path: str | None = None) -> list[str]:
    """Folders on the person's PATH that no enabled tool covers: candidates to add as a custom tool."""
    covered = [_x(p) for p in SYSTEM_RO] + [_x(r) for t in NATIVE_KNOWN for r in t["roots"]] \
        + [c["path"] for c in pol["native"]["custom_tools"]]
    user_home = os.path.realpath(Path.home())
    out = []
    for d in (host_path if host_path is not None else os.environ.get("PATH", "")).split(":"):
        if not d or not os.path.isdir(d):
            continue
        d = os.path.realpath(d)
        root = os.path.dirname(d) if os.path.basename(d) == "bin" else d
        if root in (user_home, "/", "/opt", "/usr") or policy.is_within(user_home, root):
            root = d
        if any(policy.is_within(d, c) for c in covered) or root in out:
            continue
        try:
            policy.check_grant(root, "ro")
        except policy.PolicyError:
            continue
        out.append(root)
    return out


def container_enabled(pol: dict) -> list[dict]:
    state = pol["container"]["tools"]
    return [t for t in CONTAINER_TOOLS if state.get(t["id"], t["default"])]


def container_listing(pol: dict) -> list[dict]:
    state = pol["container"]["tools"]
    return [{"id": t["id"], "label": t["label"], "about": t["about"], "present": True,
             "enabled": bool(state.get(t["id"], t["default"])),
             "paths": t.get("apt", []) + t.get("pip", [])} for t in CONTAINER_TOOLS]
