"""The native backend: macOS's own sandbox (Seatbelt, via /usr/bin/sandbox-exec).

The profile starts from "deny everything" and allows, in this order: the operating system (read-only), the enabled
tool locations (read-only), the sandbox's own home, then the person's folder list. Later rules win in a profile, so
the folder list is written shortest path first (the most specific entry decides) and the protections that nothing
may override come last. The kernel enforces it on the process and everything it starts; it cannot be lifted from
inside.
"""
from __future__ import annotations

import os
import re

from . import policy, prep, tools

SANDBOX_EXEC = "/usr/bin/sandbox-exec"

# Services a command-line program needs to start, resolve names and check TLS certificates. Deliberately absent:
# the keychain (SecurityServer), LaunchServices and Apple Events (open, osascript), the pasteboard, launchd jobs.
MACH = ["com.apple.system.opendirectoryd.libinfo", "com.apple.system.opendirectoryd.membership",
        "com.apple.system.DirectoryService.libinfo_v1", "com.apple.system.logger", "com.apple.logd",
        "com.apple.system.notification_center", "com.apple.trustd.agent", "com.apple.trustd",
        "com.apple.dnssd.service", "com.apple.SystemConfiguration.configd",
        "com.apple.SystemConfiguration.DNSConfiguration", "com.apple.FSEvents", "com.apple.bsd.dirhelper",
        "com.apple.cfprefsd.daemon", "com.apple.cfprefsd.agent", "com.apple.diagnosticd",
        "com.apple.ocspd", "com.apple.networkd", "com.apple.system.libinfo.muser"]


def q(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _rx(s: str) -> str:
    return re.sub(r"([.^$*+?()\[\]{}|\\])", r"\\\1", s).replace('"', '\\"')


def _ancestors(path: str) -> list[str]:
    out, p = [], os.path.dirname(path)
    while p and p != "/":
        out.append(p)
        p = os.path.dirname(p)
    return out + ["/"]


def build(pol: dict, cwd: str, host_env: dict[str, str], extra_ro: list[str] | None = None,
          no_write: list[str] | None = None) -> tuple[str, dict]:
    """The Seatbelt profile for this policy and the environment to start the sandbox with."""
    d = prep.dirs("native")
    o = pol["options"]
    enabled = tools.native_enabled(pol)
    sys_ro = [os.path.realpath(p) for p in tools.SYSTEM_RO]
    tool_ro = [r for t in enabled for r in t["roots"]] + list(extra_ro or [])
    hide = [h for t in enabled for h in t["hide"]]
    folders = sorted(pol["folders"], key=lambda f: len(f["path"]))
    # As named, not resolved: were the name ever a link, allowing what it points at would hand that folder over.
    sb_root = str(d["root"])
    sb_top = sorted({str(p) for b in policy.BACKENDS for p in prep.dirs(b).values()})
    me = os.path.realpath(policy.home())

    # Every folder on the way to something readable can be stat'ed (so paths resolve) but not listed.
    readable = sys_ro + tool_ro + [sb_root] + [f["path"] for f in folders if f["access"] != "none"]
    meta = sorted({a for p in readable for a in _ancestors(p)})

    L = ["(version 1)", "(deny default)",
         "; ---- processes: start programs freely, but only see and signal those inside this sandbox",
         "(allow process-exec)", "(allow process-fork)",
         "(allow signal (target same-sandbox))", "(allow process-info* (target same-sandbox))",
         "(allow process-info-codesignature)", "(allow process-codesigning-status*)",
         "(allow sysctl-read)", "(allow system-fsctl)",
         "(allow ipc-posix-sem)", "(allow ipc-posix-shm*)", "(allow pseudo-tty)",
         "(allow mach-lookup " + " ".join(f"(global-name {q(m)})" for m in MACH) + ")",
         "; ---- devices and terminals",
         '(allow file-read* file-write* file-ioctl (literal "/dev/null") (literal "/dev/zero") (literal "/dev/tty") '
         '(literal "/dev/ptmx") (literal "/dev/dtracehelper") (regex #"^/dev/ttys[0-9]+$") (regex #"^/dev/fd/[0-9]+$") '
         '(literal "/dev/stdin") (literal "/dev/stdout") (literal "/dev/stderr"))',
         '(allow file-read* (literal "/dev/random") (literal "/dev/urandom") (literal "/dev/autofs_nowait") '
         '(literal "/dev") (literal "/dev/fd"))',
         "; ---- path resolution: folders leading to something allowed can be stat'ed, not listed",
         "(allow file-read-metadata " + " ".join(f"(literal {q(m)})" for m in meta) + ")",
         '(allow file-read* (literal "/"))',
         '(allow file-read-metadata (literal "/tmp") (literal "/var") (literal "/etc") (literal "/private/tmp") '
         '(literal "/private/var/tmp") (literal "/private/var/run"))',
         "; ---- the operating system, read-only"]
    L.append("(allow file-read* " + " ".join(f"(subpath {q(p)})" for p in sys_ro) + ")")
    if "/usr/local" not in [os.path.realpath(r) for r in tool_ro]:
        L.append('(deny file-read* (subpath "/usr/local"))')
    L.append("; ---- tool locations, read-only")
    if tool_ro:
        L.append("(allow file-read* " + " ".join(f"(subpath {q(p)})" for p in tool_ro) + ")")
    if hide:
        L.append("(deny file-read* file-write* " + " ".join(f"(subpath {q(p)})" for p in hide) + ")")
    L += ["; ---- the sandbox's own home, Freehand home, temp and request outbox",
          f"(allow file-read* file-write* (subpath {q(sb_root)}))"]
    # Apple's developer tools ignore TMPDIR and keep two caches in the per-user system folders; without them git
    # and clang (both go through xcrun) do not start. Only those caches are opened, not the folders around them.
    try:
        utmp = os.path.realpath(os.confstr(65537)).rstrip("/")
        ucache = os.path.realpath(os.confstr(65538)).rstrip("/")
        L += ["; ---- caches of Apple's developer tools (xcrun, clang modules)",
              f'(allow file-read* file-write* (regex #"^{_rx(utmp)}/xcrun_db") (subpath {q(ucache + "/clang")}) '
              f'(subpath {q(ucache + "/org.llvm.clang")}) (regex #"^{_rx(ucache)}/org\\.llvm\\.clang\\.[^/]+(/|$)"))',
              "(allow file-read-metadata " + " ".join(f"(literal {q(a)})" for a in
                                                      sorted(set(_ancestors(utmp + "/x") + _ancestors(ucache + "/x")))) + ")"]
    except (OSError, ValueError, TypeError):
        pass
    if o["shared_tmp"]:
        L += ["; ---- the machine's shared temp folders (switched on by the person)",
              '(allow file-read* file-write* (subpath "/private/tmp") (subpath "/private/var/tmp"))']
    L.append("; ---- the person's folder list, shortest path first so the most specific entry wins")
    for f in folders:
        p = q(f["path"])
        if f["access"] == "rw":
            L.append(f"(allow file-read* file-write* (subpath {p}))")
        elif f["access"] == "ro":
            L += [f"(allow file-read* (subpath {p}))", f"(deny file-write* (subpath {p}))"]
        else:
            L.append(f"(deny file-read* file-write* (subpath {p}))")
    truncated = False
    if o["protect_git"]:
        repos, truncated = prep.git_repos(pol)
        if repos:
            L.append("; ---- git hooks and config of existing repositories: they run code on the host")
        for grant, repo in repos:
            for p in prep.git_protected(repo):
                L.append(f"(deny file-write* (subpath {q(p)}))")
            # Renaming .git (or a folder above it) aside and building a new one would get around the two rules above.
            keep = [os.path.join(repo, ".git")]
            cur = repo
            while cur != grant and policy.is_within(cur, grant):
                keep.append(cur)
                cur = os.path.dirname(cur)
            L.append("(deny file-write-unlink " + " ".join(f"(literal {q(k)})" for k in keep) + ")")
    L += ["; ---- never, whatever is above: llmc's own state and code, and the real Freehand home",
          f"(deny file-read* file-write* (subpath {q(me)}))",
          f"(allow file-read-metadata (literal {q(me)}))",
          f"(allow file-read* file-write* (subpath {q(sb_root)}))",
          "; its own folders stay where they are: llmc writes into them outside the sandbox at the next start, and a "
          "link put in the place of one would lead that elsewhere",
          "(deny file-write-unlink " + " ".join(f"(literal {q(p)})" for p in sb_top) + ")",
          f"(deny file-read* file-write* (subpath {q(str(policy.real_freehand_home()))}))",
          "(deny file-write* " + " ".join(f"(subpath {q(p)})" for p in
                                          [str(policy.source_root())] + list(no_write or [])) + ")",
          "; ---- network: the internet, name lookups, and servers of its own on localhost",
          '(allow network-outbound (remote ip "*:*"))',
          '(allow network-outbound (literal "/private/var/run/mDNSResponder") (literal "/private/var/run/syslog"))',
          '(allow network-bind (local ip "*:*"))', '(allow network-inbound (local ip "localhost:*"))',
          "(allow system-socket)"]
    if not o["localhost"]:
        L += ["; ---- services listening on this Mac's localhost are out of reach",
              '(deny network-outbound (remote ip "localhost:*"))']
    profile = "\n".join(L) + "\n"

    env = prep.base_env(pol, d, host_env)
    env["TMPDIR"] = str(d["tmp"]) + "/"
    for k in ("USER", "LOGNAME", "SHELL"):
        if host_env.get(k):
            env[k] = host_env[k]
    for t in enabled:
        for k in t["env"]:
            if host_env.get(k):
                env[k] = host_env[k]
    allowed_roots = sys_ro + tool_ro
    path = [str(d["bin"])]
    host_path = [os.path.realpath(p) for p in host_env.get("PATH", "").split(":") if p]
    for p in host_path + [b for t in enabled for b in t["bins"]] + tools.SYSTEM_BINS:
        if p not in path and os.path.isdir(p) and any(policy.is_within(p, r) for r in allowed_roots) \
                and not (p.startswith("/usr/local") and "/usr/local" not in tool_ro):
            path.append(p)
    env["PATH"] = ":".join(path)
    return profile, {"env": env, "git_truncated": truncated}


def command(profile_path: str, argv: list[str]) -> list[str]:
    return [SANDBOX_EXEC, "-f", profile_path] + argv
