"""The container backend: a Linux container (podman or docker) that is given the granted folders and nothing else.

Folders are mounted at the same absolute path they have on the host (a Mac or a Linux machine), so a path means the
same thing inside and out.
What is not mounted does not exist in there. The image holds Freehand and the tools switched on in the policy; its
name carries a hash of its recipe, so changing a tool simply leads to another image being built.

Two engines can run it, podman and docker; the policy names one or leaves the choice to what is installed. They take
the same recipe and nearly the same command line. Where they differ (how the engine itself is started, how the
container learns the time zone, under which names it sees the Mac) is marked below.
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
# What the engine's virtual machine shares with macOS by default (podman machine, Docker Desktop). On Linux the
# engine runs on the host itself and any folder can be mounted.
SHARED_PREFIXES = ("/Users/", "/private/", "/var/folders/")
# Where each engine's program is when it is not on PATH (the page's server may have been started with a short one).
LOCATIONS = {
    "podman": ("/opt/podman/bin/podman", "/opt/homebrew/bin/podman", "/usr/local/bin/podman", "/usr/bin/podman"),
    "docker": ("/usr/local/bin/docker", "/opt/homebrew/bin/docker", "/usr/bin/docker", "/snap/bin/docker",
               "/Applications/Docker.app/Contents/Resources/bin/docker", "~/.docker/bin/docker",
               "~/.orbstack/bin/docker", "~/.rd/bin/docker"),
}

ENTRY = r'''#!/bin/sh
# First process in the sandbox. With LLMC_BLOCK_HOST=1 it starts with one extra privilege (NET_ADMIN), uses it to cut
# the routes that lead back to the machine the container runs on, and gives it up for good before the real program
# starts. Cut off: the host's own localhost under every name the engines give it (podman, Docker Desktop, OrbStack,
# colima and Rancher Desktop), the engine's gateway (podman's serves an API that can open ports on the Mac; on Linux
# it is the host's address on the container network) and the address that maps to the podman machine's loopback
# (169.254.1.2). With LLMC_RUN_AS=uid:gid (a Linux engine whose root is the host's root) the program then runs as
# that person, so what it writes in their folders is theirs.
as=""
if [ -n "$LLMC_RUN_AS" ]; then
  as="setpriv --reuid=${LLMC_RUN_AS%:*} --regid=${LLMC_RUN_AS#*:} --clear-groups --"
fi
if [ "$LLMC_BLOCK_HOST" = 1 ]; then
  names="host.containers.internal gateway.containers.internal host.docker.internal gateway.docker.internal"
  names="$names docker.for.mac.host.internal host.lima.internal host.orb.internal host.internal"
  names="$names host.rancher-desktop.internal"
  ips=$(getent ahostsv4 $names 2>/dev/null | awk '$1 !~ /^127\./ {print $1}' | sort -u)
  if [ "$LLMC_HOST_OS" = linux ]; then
    gw=$(ip route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "via") {print $(i + 1); exit}}')
    case "$gw" in *:*) gw6=$gw; gw="";; esac
    ips="$ips $gw"
  fi
  for ip in $ips 169.254.1.2; do
    ip route replace blackhole "$ip/32" || { echo "llmc: could not block the route to the host ($ip); not starting." >&2; exit 97; }
  done
  # Some engines give the host an IPv6 address as well. (A name with none comes back as ::ffff:a.b.c.d: done above.)
  if [ -e /proc/net/if_inet6 ]; then
    for ip in $(getent ahostsv6 $names 2>/dev/null | awk '$1 !~ /^::ffff:/ && $1 != "::1" {print $1}' | sort -u) $gw6; do
      ip -6 route replace blackhole "$ip/128" || { echo "llmc: could not block the route to the host ($ip); not starting." >&2; exit 97; }
    done
  fi
  if [ "$LLMC_ENGINE" = docker ] && [ -z "$ips" ]; then
    echo "llmc: note: this docker gives the host no name llmc knows, so its localhost may be reachable. Check with: llmc doctor" >&2
  fi
  exec setpriv --bounding-set=-net_admin,-setpcap --inh-caps=-net_admin,-setpcap -- $as "$@"
fi
exec $as "$@"
'''

class ContainerError(RuntimeError):
    pass


def linux() -> bool:
    """True on a Linux host, where the engine runs on the machine itself rather than in a virtual machine."""
    return sys.platform.startswith("linux")


def _alternative() -> str:
    return "" if linux() else " or use the macOS sandbox instead:  llmc backend native"


def _find(name: str) -> str | None:
    exe = shutil.which(name)
    if exe:
        return exe
    for p in LOCATIONS[name]:
        p = os.path.expanduser(p)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


def engine(pol: dict) -> str:
    """'podman' or 'docker': the one the policy names, or, left to llmc, the one that is installed (podman first)."""
    want = pol["container"]["engine"]
    if want != "auto":
        return want
    return next((name for name in ("podman", "docker") if _find(name)), "podman")


def installed() -> dict[str, bool]:
    return {name: _find(name) is not None for name in LOCATIONS}


def exe(pol: dict) -> str:
    """The engine's program."""
    name = engine(pol)
    path = _find(name)
    if path:
        return path
    if pol["container"]["engine"] == "auto":
        raise ContainerError("Neither podman nor docker is installed. Install one (https://podman.io, "
                             f"https://www.docker.com){_alternative()}")
    other = "docker" if name == "podman" else "podman"
    raise ContainerError(f"{name} is not installed. Install it, choose the other engine (llmc engine {other})"
                         f"{_alternative()}")


def _run(pol: dict, args: list[str], timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run([exe(pol)] + args, capture_output=True, text=True, timeout=timeout)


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


def machine_state(pol: dict) -> str:
    """'ready', 'stopped' (the engine is there but not running), 'none' (podman without a machine) or 'missing'
    (the engine is not installed)."""
    try:
        if linux():
            # No machine on Linux: the engine works from this shell or it does not.
            if engine(pol) == "docker":
                r = _run(pol, ["version", "--format", "{{.Server.Version}}"], timeout=30)
                return "ready" if r.returncode == 0 and r.stdout.strip() else "stopped"
            return "ready" if _run(pol, ["info"], timeout=30).returncode == 0 else "stopped"
        if engine(pol) == "docker":
            # docker has no machine of its own to list: Docker Desktop, colima or OrbStack runs, or it does not.
            r = _run(pol, ["version", "--format", "{{.Server.Version}}"], timeout=30)
            return "ready" if r.returncode == 0 and r.stdout.strip() else "stopped"
        if _run(pol, ["info"], timeout=30).returncode == 0:
            return "ready"
        r = _run(pol, ["machine", "list", "--format", "json"], timeout=30)
        machines = json.loads(r.stdout or "[]") if r.returncode == 0 else []
        return "stopped" if machines else "none"
    except ContainerError:
        return "missing"
    except (OSError, ValueError, subprocess.SubprocessError):
        return "stopped" if engine(pol) == "docker" or linux() else "none"


def ensure_machine(pol: dict, create: bool, quiet: bool = False) -> None:
    st = machine_state(pol)
    if st == "ready":
        return
    if st == "missing":
        exe(pol)
    if linux():
        raise ContainerError(_linux_trouble(pol))
    if engine(pol) == "docker":
        raise ContainerError("docker is installed but not running. Start it (Docker Desktop, OrbStack, "
                             "`colima start`, …) and try again.")
    if st == "none":
        if not create:
            raise ContainerError("podman has no virtual machine yet. Create it once with:  llmc setup")
        print("llmc: creating the podman virtual machine (a download of about 1 GB, once)…", file=sys.stderr)
        if subprocess.run([exe(pol), "machine", "init"], stdout=sys.stderr).returncode != 0:
            raise ContainerError("podman machine init failed (see above).")
    if not quiet:
        print("llmc: starting the podman virtual machine…", file=sys.stderr)
    r = subprocess.run([exe(pol), "machine", "start"], capture_output=True, text=True)
    if r.returncode != 0 and machine_state(pol) != "ready":
        raise ContainerError("podman machine start failed:\n" + (r.stderr or r.stdout).strip())


def _linux_trouble(pol: dict) -> str:
    """Why the engine does not answer on this Linux machine, in the person's terms."""
    name = engine(pol)
    try:
        r = _run(pol, ["info"], timeout=30)
        said = (r.stderr or r.stdout).strip().splitlines()
    except (ContainerError, OSError, subprocess.SubprocessError):
        said = []
    said = said[-1] if said else ""
    if name == "docker":
        if "permission denied" in said.lower():
            return ("docker is running but you may not use it. Add yourself to the docker group "
                    "(`sudo usermod -aG docker $USER`, then log in again), or use rootless docker or podman. "
                    f"({said})")
        return ("docker is installed but not running. Start it (`sudo systemctl start docker`, or "
                "`systemctl --user start docker` for rootless docker) and try again." + (f" ({said})" if said else ""))
    return "podman does not work from this shell. Check `podman info`." + (f" ({said})" if said else "")


def rootless(pol: dict) -> bool:
    """Whether the engine's root is an ordinary user of this machine (rootless podman or docker), so that what the
    container's root writes belongs to the person."""
    try:
        if engine(pol) == "docker":
            r = _run(pol, ["info", "--format", "{{.SecurityOptions}}"], timeout=30)
            return r.returncode == 0 and "rootless" in r.stdout
        r = _run(pol, ["info", "--format", "{{.Host.Security.Rootless}}"], timeout=30)
        return r.returncode == 0 and r.stdout.strip() == "true"
    except (ContainerError, OSError, subprocess.SubprocessError):
        return True


def selinux_enforcing() -> bool:
    try:
        with open("/sys/fs/selinux/enforce") as f:
            return f.read().strip() == "1"
    except OSError:
        return False


def image_exists(pol: dict) -> bool:
    try:
        args = ["image", "inspect", "--format", "{{.Id}}"] if engine(pol) == "docker" else ["image", "exists"]
        return _run(pol, args + [image_tag(pol)], timeout=30).returncode == 0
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
    cmd = [exe(pol), "build", "-t", tag, "--label", "llmc=1", "-f", str(ctx / "Containerfile"), str(ctx)]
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
    return linux() or path.startswith(SHARED_PREFIXES)


def mounts(pol: dict, d: dict[str, Path]) -> tuple[list[str], dict]:
    """The -v/--tmpfs arguments, outermost path first, and notes about what could not be mounted."""
    info: dict = {"skipped": [], "git_truncated": False}
    out: list[tuple[str, list[str]]] = []          # (destination, the engine's arguments)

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
            info["skipped"].append((p, f"is outside what {engine(pol)}'s virtual machine shares with macOS "
                                       "(/Users, /private, /var/folders)"))
            continue
        if "," in p or ":" in p:
            info["skipped"].append((p, f"has a comma or colon in its name, which {engine(pol)} cannot mount"))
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
    # 'none' entries and read-only overlays must come after what they sit in. Both engines mount by depth; given
    # one destination twice podman takes the last and docker refuses, so each is passed once, the last one said.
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
    eng = engine(pol)
    env["LLMC_ENGINE"] = eng
    extra: list[str] = []
    if linux():
        env["LLMC_HOST_OS"] = "linux"
        if not rootless(pol):
            env["LLMC_RUN_AS"] = f"{os.getuid()}:{os.getgid()}"          # not root: files stay the person's own
        if selinux_enforcing():
            extra.append("--security-opt=label=disable")                  # else a bind mount is refused; relabelling
        if eng == "docker" and block:                                     # the person's folders would be worse
            extra.append("--add-host=host.docker.internal:host-gateway")  # so the entry script finds the name to cut
    cmd = [exe(pol), "run", "--rm", "-i", "--init", "--hostname", "llmc", "--label", "llmc=1",
           "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=4096", "--log-driver=none"]
    if eng == "podman":
        cmd.append("--tz=local")
    elif "TZ" not in env and local_zone():
        env["TZ"] = local_zone()                     # docker has no --tz: the image has the zone files, name one
    cmd += extra
    if tty:
        cmd.append("-t")
    if name:
        cmd += ["--name", name]
    cmd += [f"--cap-add={c}" for c in caps]
    # A variable handed through from the person's environment (API keys among them) is passed by name, so its
    # value never appears on the engine's command line; the ones llmc sets itself (HOME, PATH) are not secrets.
    for k in sorted(env):
        cmd += ["-e", k if host_env.get(k) == env[k] else f"{k}={env[k]}"]
    cmd += m
    cmd += ["-w", cwd if os.path.isdir(cwd) else home, image_tag(pol)] + argv
    return cmd, info


def local_zone() -> str | None:
    """This machine's time zone by name ("Europe/Berlin"), read off where /etc/localtime points."""
    try:
        zone = os.path.realpath("/etc/localtime").partition("/zoneinfo/")[2]
    except OSError:
        return None
    return zone if zone and all(c.isalnum() or c in "/_+-" for c in zone) else None


def build_run(pol: dict, cwd: str, argv: list[str], host_env: dict[str, str], d: dict[str, Path],
              quiet: bool = False, tty: bool = True, name: str | None = None) -> tuple[list[str], dict]:
    ensure_machine(pol, create=False, quiet=quiet)
    if not image_exists(pol):
        build_image(pol, quiet=quiet)
    cmd, info = run_args(pol, cwd, argv, host_env, d, tty, name)
    for p, why in info["skipped"]:
        print(f"llmc: note: {p} {why}; it is not available in the container.", file=sys.stderr)
    if policy.effective(pol, cwd) != "none" and not _mountable(cwd):
        raise ContainerError(f"{cwd} is outside what {engine(pol)}'s virtual machine shares with macOS. Work "
                             "under /Users, or use:  llmc backend native")
    return cmd, info


def setup(pol: dict, machine: bool = True) -> int:
    ensure_machine(pol, create=machine)
    tag = build_image(pol)
    print(f"llmc: the sandbox image is ready ({tag}).", file=sys.stderr)
    return 0


def prune() -> None:
    """Remove sandbox images that no longer match the policy (each tool change builds a new one)."""
    try:
        pol = policy.load()
        cur = image_tag(pol)
        r = _run(pol, ["images", "--format", "{{.Repository}}:{{.Tag}}", "--filter", "label=llmc=1"], timeout=30)
        for line in r.stdout.split():
            if line.startswith("localhost/llmc-sandbox:") and line != cur:
                _run(pol, ["rmi", line], timeout=60)
    except (ContainerError, OSError, subprocess.SubprocessError):
        pass
