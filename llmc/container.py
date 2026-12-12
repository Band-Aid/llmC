"""The container backend: a Linux container (podman) that is given the granted folders and nothing else.

Folders are mounted at the same absolute path they have on the Mac, so a path means the same thing inside and out.
What is not mounted does not exist in there. The image holds Freehand and the tools switched on in the policy; its
name carries a hash of its recipe, so changing a tool simply leads to another image being built.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from . import policy, prep, tools

BASE_IMAGE = "docker.io/library/python:3.12-slim"
# What a root shell in the container may still do: own and edit files, switch user (apt needs it), signal its own
# processes, bind low ports. No raw sockets, no mounts, no kernel modules, no tracing other namespaces.
CAPS = ["CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "SETUID", "SETGID", "KILL", "NET_BIND_SERVICE"]
SHARED_PREFIXES = ("/Users/", "/private/", "/var/folders/")      # what a default podman machine shares with macOS

ENTRY = r'''#!/bin/sh
# First process in the sandbox. With LLMC_BLOCK_HOST=1 it starts with one extra privilege (NET_ADMIN), uses it to cut
# the routes that lead back to the machine the container runs on, and gives it up for good before the real program
# starts. Cut off: the Mac's own localhost (host.containers.internal), the podman machine's gateway (it serves an
# API that can open ports on the Mac) and the address that maps to the machine's loopback (169.254.1.2).
if [ "$LLMC_BLOCK_HOST" = 1 ]; then
  ips=$(getent ahostsv4 host.containers.internal host.docker.internal gateway.containers.internal 2>/dev/null | awk '{print $1}' | sort -u)
  for ip in $ips 169.254.1.2; do
    ip route replace blackhole "$ip/32" || { echo "llmc: could not block the route to the host ($ip); not starting." >&2; exit 97; }
  done
  exec setpriv --bounding-set=-net_admin,-setpcap --inh-caps=-net_admin,-setpcap -- "$@"
fi
exec "$@"
'''


class ContainerError(RuntimeError):
    pass


def podman() -> str:
    exe = shutil.which("podman") or ("/opt/podman/bin/podman" if os.path.exists("/opt/podman/bin/podman") else None)
    if not exe:
        raise ContainerError("podman is not installed. Install it (https://podman.io) or use the macOS sandbox "
                             "instead:  llmc backend native")
    return exe


def _run(args: list[str], timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run([podman()] + args, capture_output=True, text=True, timeout=timeout)


SRC_FILES = ("pyproject.toml", "README.md", "LICENSE", "THIRD_PARTY_NOTICES.md")


def freehand_source() -> tuple[str, str] | None:
    """(folder, fingerprint) when the person's Freehand is installed from a source folder (a checkout, an editable
    install): the image is then built from that same code rather than from whatever PyPI has under that version."""
    if os.environ.get("LLMC_FREEHAND_SPEC"):
        return None
    inst = prep.freehand_install()
    src = inst and inst.get("source")
    if not src or not os.path.isdir(os.path.join(src, "src")):
        return None
    h = hashlib.sha256()
    for root, dirnames, files in os.walk(os.path.join(src, "src")):
        dirnames[:] = sorted(x for x in dirnames if x != "__pycache__" and not x.endswith(".egg-info"))
        for name in sorted(files):
            try:
                st = os.stat(os.path.join(root, name))
            except OSError:
                continue
            h.update(f"{os.path.join(root, name)}\0{st.st_size}\0{st.st_mtime_ns}\n".encode())
    return src, h.hexdigest()[:12]


def freehand_spec() -> str:
    if os.environ.get("LLMC_FREEHAND_SPEC"):
        return os.environ["LLMC_FREEHAND_SPEC"]
    inst = prep.freehand_install()
    v = inst["version"] if inst else ""
    return f"freehand-ai=={v}" if v and all(c.isalnum() or c in ".-+" for c in v) else "freehand-ai"


def containerfile(pol: dict) -> str:
    enabled = tools.container_enabled(pol)
    apt = sorted({a for t in enabled for a in t.get("apt", [])})
    pip = sorted({a for t in enabled for a in t.get("pip", [])})
    extra = [x for x in pol["container"]["packages"] if policy.package_ok(x)]
    spec = freehand_spec()
    install = "apt-get update && apt-get install -y --no-install-recommends {} && rm -rf /var/lib/apt/lists/*"
    L = [f"FROM {BASE_IMAGE}",
         "ENV DEBIAN_FRONTEND=noninteractive PIP_ROOT_USER_ACTION=ignore PIP_DISABLE_PIP_VERSION_CHECK=1 LANG=C.UTF-8",
         "RUN " + install.format(" ".join(tools.CONTAINER_BASE_APT)),
         ]
    src = freehand_source()
    if src:
        L += [f"# Freehand as installed on this Mac: {src[0]} (source state {src[1]})",
              "COPY freehand-src /opt/freehand-src",
              "RUN pip install --no-cache-dir /opt/freehand-src"]
    else:
        L.append(f"RUN pip install --no-cache-dir '{spec}' || pip install --no-cache-dir freehand-ai")
    if apt:
        L.append("RUN " + install.format(" ".join(apt)))
    if pip:
        L.append("RUN pip install --no-cache-dir " + " ".join(pip))
    if extra:
        L.append("RUN " + install.format(" ".join(extra)))
    L += ["COPY llmc-entry /usr/local/bin/llmc-entry",
          "RUN chmod 755 /usr/local/bin/llmc-entry && git config --system --add safe.directory '*'",
          'ENTRYPOINT ["/usr/local/bin/llmc-entry"]']
    return "\n".join(L) + "\n"


def image_tag(pol: dict) -> str:
    h = hashlib.sha256((containerfile(pol) + "\0" + ENTRY).encode()).hexdigest()[:12]
    return f"localhost/llmc-sandbox:{h}"


def machine_state() -> str:
    """'ready', 'stopped' (a machine exists but is not running), 'none' (no machine) or 'missing' (no podman)."""
    try:
        if _run(["info"], timeout=30).returncode == 0:
            return "ready"
        r = _run(["machine", "list", "--format", "json"], timeout=30)
        machines = json.loads(r.stdout or "[]") if r.returncode == 0 else []
        return "stopped" if machines else "none"
    except ContainerError:
        return "missing"
    except (OSError, ValueError, subprocess.SubprocessError):
        return "none"


def ensure_machine(create: bool, quiet: bool = False) -> None:
    st = machine_state()
    if st == "ready":
        return
    if st == "missing":
        podman()
    if st == "none":
        if not create:
            raise ContainerError("podman has no virtual machine yet. Create it once with:  llmc setup")
        print("llmc: creating the podman virtual machine (a download of about 1 GB, once)…", file=sys.stderr)
        if subprocess.run([podman(), "machine", "init"], stdout=sys.stderr).returncode != 0:
            raise ContainerError("podman machine init failed (see above).")
    if not quiet:
        print("llmc: starting the podman virtual machine…", file=sys.stderr)
    r = subprocess.run([podman(), "machine", "start"], capture_output=True, text=True)
    if r.returncode != 0 and machine_state() != "ready":
        raise ContainerError("podman machine start failed:\n" + (r.stderr or r.stdout).strip())


def image_exists(pol: dict) -> bool:
    try:
        return _run(["image", "exists", image_tag(pol)], timeout=30).returncode == 0
    except (ContainerError, OSError, subprocess.SubprocessError):
        return False


def build_image(pol: dict, quiet: bool = False, log=None) -> str:
    tag = image_tag(pol)
    ctx = policy.home() / "build" / tag.split(":")[1]
    ctx.mkdir(parents=True, exist_ok=True)
    (ctx / "Containerfile").write_text(containerfile(pol))
    (ctx / "llmc-entry").write_text(ENTRY)
    src = freehand_source()
    if src:
        dest = ctx / "freehand-src"
        shutil.rmtree(dest, ignore_errors=True)
        dest.mkdir()
        for name in SRC_FILES:
            if os.path.isfile(os.path.join(src[0], name)):
                shutil.copy2(os.path.join(src[0], name), dest / name)
        shutil.copytree(os.path.join(src[0], "src"), dest / "src", symlinks=False,
                        ignore=shutil.ignore_patterns("__pycache__", "*.egg-info", "*.pyc"))
    cmd = [podman(), "build", "-t", tag, "--label", "llmc=1", "-f", str(ctx / "Containerfile"), str(ctx)]
    if log is not None:
        r = subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT)
    elif quiet:
        r = subprocess.run(cmd, capture_output=True, text=True)
    else:
        print(f"llmc: building the sandbox image {tag} (a few minutes the first time)…", file=sys.stderr)
        r = subprocess.run(cmd, stdout=sys.stderr)
    if r.returncode != 0:
        tail = ("\n" + (r.stdout or "")[-3000:] + (r.stderr or "")[-3000:]) if quiet and log is None else ""
        raise ContainerError(f"building the sandbox image failed.{tail}\nIf an added package name is wrong, remove "
                             "it (llmc package remove NAME) and try again.")
    return tag


def _mountable(path: str) -> bool:
    return path.startswith(SHARED_PREFIXES)


def mounts(pol: dict, d: dict[str, Path]) -> tuple[list[str], dict]:
    """The -v/--tmpfs arguments, outermost path first, and notes about what could not be mounted."""
    info: dict = {"skipped": [], "git_truncated": False}
    out: list[tuple[str, list[str]]] = []          # (destination, podman arguments)

    def bind(path: str, ro: bool) -> None:
        out.append((path, ["-v", f"{path}:{path}:{'ro' if ro else 'rw'}"]))

    for key in ("home", "freehand", "requests"):
        bind(str(d[key]), False)
    bind(str(d["bin"]), True)
    granted = []
    for f in sorted(pol["folders"], key=lambda f: len(f["path"])):
        p = f["path"]
        if f["access"] == "none":
            if not any(policy.is_within(p, g) for g in granted) or not os.path.lexists(p):
                continue                           # nothing around it is mounted: it does not exist inside anyway
            if os.path.isdir(p):
                # An empty read-only folder from the host goes over it. (Not a tmpfs: podman fills a new tmpfs
                # with a copy of what was underneath, which is the very thing being hidden.)
                empty = policy.home() / "empty"
                empty.mkdir(parents=True, exist_ok=True)
                out.append((p, ["-v", f"{empty}:{p}:ro"]))
            else:
                out.append((p, ["-v", f"/dev/null:{p}:ro"]))
            continue
        if not os.path.exists(p):
            info["skipped"].append((p, "does not exist"))
            continue
        if not _mountable(p):
            info["skipped"].append((p, "is outside what the podman machine shares with macOS (/Users, /private, "
                                       "/var/folders)"))
            continue
        if "," in p or ":" in p:
            info["skipped"].append((p, "has a comma or colon in its name, which podman cannot mount"))
            continue
        bind(p, f["access"] == "ro")
        granted.append(p)
    if pol["options"]["protect_git"]:
        repos, info["git_truncated"] = prep.git_repos(pol)
        for grant, repo in repos:
            if not any(policy.is_within(repo, g) for g in granted) or "," in repo or ":" in repo:
                continue
            # A folder that is a mount point cannot be renamed aside, so .git and what is above it stay in place.
            cur = repo
            while cur != grant and policy.is_within(cur, grant):
                bind(cur, False)
                cur = os.path.dirname(cur)
            bind(os.path.join(repo, ".git"), False)
            for p in prep.git_protected(repo):
                if p.endswith("/hooks") and not os.path.exists(p) and os.path.isdir(os.path.dirname(p)):
                    os.makedirs(p, exist_ok=True)
                if os.path.exists(p):
                    bind(p, True)
    for p in prep.host_code():
        if any(policy.is_within(p, g) for g in granted) and os.path.exists(p):
            bind(p, True)
    # 'none' entries and read-only overlays must come after what they sit in; podman orders by depth, and for
    # equal destinations the last one wins.
    seen: dict[str, list[str]] = {}
    for dest, args in sorted(out, key=lambda x: (x[0].count("/"), len(x[0]))):
        if dest in seen and args[-1].endswith(":rw"):
            continue                               # never let a later read-write self-bind undo a read-only one
        seen[dest] = args
    flat: list[str] = []
    for dest in sorted(seen, key=lambda x: (x.count("/"), len(x))):
        flat += seen[dest]
    return flat, info


def run_args(pol: dict, cwd: str, argv: list[str], host_env: dict[str, str], d: dict[str, Path],
             tty: bool, name: str | None = None) -> tuple[list[str], dict]:
    m, info = mounts(pol, d)
    env = prep.base_env(pol, d, host_env)
    env["LANG"] = "C.UTF-8"
    env.pop("LC_ALL", None)
    env.pop("LC_CTYPE", None)
    home = str(d["home"])
    env["PATH"] = ":".join([str(d["bin"]), f"{home}/.local/bin", f"{home}/go/bin", f"{home}/.cargo/bin",
                            "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"])
    caps = list(CAPS)
    block = not pol["options"]["localhost"]
    if block:
        caps += ["NET_ADMIN", "SETPCAP"]             # both given up by llmc-entry before the program starts
        env["LLMC_BLOCK_HOST"] = "1"
    cmd = [podman(), "run", "--rm", "-i", "--init", "--hostname", "llmc", "--label", "llmc=1",
           "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=4096", "--tz=local",
           "--log-driver=none"]
    if tty:
        cmd.append("-t")
    if name:
        cmd += ["--name", name]
    cmd += [f"--cap-add={c}" for c in caps]
    # A variable handed through from the person's environment (API keys among them) is passed by name, so its
    # value never appears on podman's command line; the ones llmc sets itself (HOME, PATH) are not secrets.
    for k in sorted(env):
        cmd += ["-e", k if host_env.get(k) == env[k] else f"{k}={env[k]}"]
    cmd += m
    cmd += ["-w", cwd if os.path.isdir(cwd) else home, image_tag(pol)] + argv
    return cmd, info


def build_run(pol: dict, cwd: str, argv: list[str], host_env: dict[str, str], d: dict[str, Path],
              quiet: bool = False, tty: bool = True, name: str | None = None) -> tuple[list[str], dict]:
    ensure_machine(create=False, quiet=quiet)
    if not image_exists(pol):
        build_image(pol, quiet=quiet)
    cmd, info = run_args(pol, cwd, argv, host_env, d, tty, name)
    for p, why in info["skipped"]:
        print(f"llmc: note: {p} {why}; it is not available in the container.", file=sys.stderr)
    if policy.effective(pol, cwd) != "none" and not _mountable(cwd):
        raise ContainerError(f"{cwd} is outside what the podman machine shares with macOS. Work under /Users, or "
                             "use:  llmc backend native")
    return cmd, info


def setup(pol: dict, machine: bool = True) -> int:
    ensure_machine(create=machine)
    tag = build_image(pol)
    print(f"llmc: the sandbox image is ready ({tag}).", file=sys.stderr)
    return 0


def prune() -> None:
    """Remove sandbox images that no longer match the policy (each tool change builds a new one)."""
    try:
        cur = image_tag(policy.load())
        r = _run(["images", "--format", "{{.Repository}}:{{.Tag}}", "--filter", "label=llmc=1"], timeout=30)
        for line in r.stdout.split():
            if line.startswith("localhost/llmc-sandbox:") and line != cur:
                _run(["rmi", line], timeout=60)
    except (ContainerError, OSError, subprocess.SubprocessError):
        pass
