"""llmc: the command a person types. `llmc` alone starts Freehand in the sandbox, in the current folder."""
from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

from . import __version__, policy, prep, skills, tools

BOLD, DIM, RED, GREEN, YELLOW, RESET = "\033[1m", "\033[2m", "\033[31m", "\033[32m", "\033[33m", "\033[0m"


def _c(code: str, s: str, stream=sys.stderr) -> str:
    return f"{code}{s}{RESET}" if stream.isatty() and not os.environ.get("NO_COLOR") else s


def say(msg: str = "") -> None:
    print(msg, file=sys.stderr)


def die(msg: str, code: int = 1):
    say(_c(RED, "llmc: ") + msg)
    sys.exit(code)


def refuse_inside() -> None:
    """Inside a sandbox there is nothing to manage: the policy is not there, by design."""
    if os.environ.get("LLMC_SANDBOX"):
        die("this is the inside of a sandbox. Permissions are managed from outside; "
            "use `llmc-request rw|ro PATH \"why\"` to ask for a folder.", 2)


# ---------------------------------------------------------------------------------------------------- running

def ensure_cwd(pol: dict, cwd: str, assume: str | None) -> dict:
    """The folder a sandbox starts in has to be granted. Ask once, here, where only the person can answer."""
    if policy.effective(pol, cwd) != "none":
        return pol
    try:
        policy.check_grant(cwd, "rw")
    except policy.PolicyError as e:
        die(str(e))
    choice = assume
    if not choice:
        if not (sys.stdin.isatty() and sys.stderr.isatty()):
            die(f"{cwd} is not in the sandbox's folder list. Grant it first:  llmc allow {cwd}   "
                "(or --ro for read-only)", 2)
        say(f"{_c(BOLD, cwd)} is not in the sandbox's folder list yet.")
        say("  [w] grant read and write   [r] grant read-only   [n] cancel")
        try:
            choice = {"w": "rw", "r": "ro"}.get(input("  > ").strip().lower()[:1])
        except (EOFError, KeyboardInterrupt):
            choice = None
        if not choice:
            die("nothing granted, nothing started.", 2)
    with policy.edit("cli", f"grant {choice} {cwd} (asked at start)") as p:
        _, warns = policy.set_folder(p, cwd, choice)
    for w in warns:
        say(_c(YELLOW, "note: ") + w)
    return policy.load()


def runs_dir() -> Path:
    d = policy.home() / "runs"
    d.mkdir(parents=True, exist_ok=True)
    return d


def launch(argv: list[str], backend: str | None, assume: str | None, quiet: bool = False,
           check_cwd: bool = True) -> int:
    refuse_inside()
    pol = policy.load()
    backend = backend or pol["backend"]
    cwd = os.path.realpath(os.getcwd())
    if backend == "container" and argv[:2] == ["freehand", "web"]:
        die("`freehand web` listens inside the container, where your browser cannot reach it. Use the terminal "
            "interface, or the macOS sandbox for this:  llmc run --backend native -- web")
    if check_cwd:
        pol = ensure_cwd(pol, cwd, assume)
    run_id = f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
    record = runs_dir() / f"{run_id}.json"
    from . import runner
    try:
        cmd, env, cleanup, info = runner.prepare(pol, backend, cwd, argv, dict(os.environ), run_id, quiet=quiet,
                                                 tty=sys.stdin.isatty() and sys.stdout.isatty())
    except runner.RunError as e:
        die(str(e))
    if info.get("git_truncated") and not quiet:
        say(_c(YELLOW, "note: ") + "more than 200 git repositories in the read-write folders; only the first 200 "
            "have their hooks and config protected. Grant narrower folders.")
    if not quiet:
        for note in info.get("skills") or []:
            say(_c(YELLOW, "note: ") + note)
        rw = [f["path"] for f in pol["folders"] if f["access"] == "rw"]
        ro = [f["path"] for f in pol["folders"] if f["access"] == "ro"]
        say(_c(DIM, f"llmc sandbox · {backend} · read-write: {', '.join(rw) or 'none'}"
               + (f" · read-only: {', '.join(ro)}" if ro else "") + " · manage: llmc ui"))
    record.write_text(json.dumps({"id": run_id, "pid": os.getpid(), "backend": backend, "cwd": cwd,
                                  "argv": argv[:6], "started": time.time(),
                                  "policy": policy.fingerprint(pol)}))
    try:
        proc = subprocess.Popen(cmd, env=env, cwd=cwd)
        # Ctrl+C belongs to the program inside; the terminal delivers it to the whole foreground group already.
        old = signal.signal(signal.SIGINT, signal.SIG_IGN)
        try:
            signal.signal(signal.SIGTERM, lambda *_: proc.terminate())
            return proc.wait()
        finally:
            signal.signal(signal.SIGINT, old)
    finally:
        for f in [record] + cleanup:
            try:
                f.unlink()
            except OSError:
                pass


# ---------------------------------------------------------------------------------------------------- managing

def cmd_ls(_args) -> int:
    pol = policy.load()
    print(f"backend: {pol['backend']}")
    if pol["backend"] == "container":
        from . import container
        left = "  (chosen by llmc: llmc engine)" if pol["container"]["engine"] == "auto" else ""
        print(f"container engine: {container.engine(pol)}{left}")
    print("folders:")
    if not pol["folders"]:
        print("  (none: the sandbox sees no folder of yours)")
    names = {"rw": "read-write", "ro": "read-only ", "none": "blocked   "}
    for f in pol["folders"]:
        print(f"  {names[f['access']]}  {f['path']}")
    on = [k for k, v in pol["options"].items() if v]
    print("options on: " + (", ".join(on) or "none"))
    if pol["env"]:
        print("environment passed in: " + ", ".join(pol["env"]))
    if pol["skills"]:
        print("skills: " + (", ".join(sorted(skills.plan(pol)[0])) or "none found") + "  (llmc skill)")
    if pol["backend"] == "native":
        print("tools: system, " + ", ".join(t["id"] for t in tools.native_enabled(pol)))
    else:
        print("tools: base, " + ", ".join(t["id"] for t in tools.container_enabled(pol))
              + ("; packages: " + ", ".join(pol["container"]["packages"]) if pol["container"]["packages"] else ""))
    return 0


def cmd_allow(args) -> int:
    refuse_inside()
    access = "ro" if args.ro else "rw"
    try:
        path = policy.norm(args.path)
        policy.check_grant(path, access)
        with policy.edit("cli", f"grant {access} {path}") as p:
            path, warns = policy.set_folder(p, path, access)
    except policy.PolicyError as e:
        die(str(e))
    for w in warns:
        say(_c(YELLOW, "note: ") + w)
    say(f"{_c(GREEN, 'granted')} {'read-only' if args.ro else 'read-write'}: {path}  (applies to sandboxes started "
        "from now on)")
    return 0


def cmd_block(args) -> int:
    refuse_inside()
    try:
        path = policy.norm(args.path)
        with policy.edit("cli", f"block {path}") as p:
            path, _ = policy.set_folder(p, path, "none")
    except policy.PolicyError as e:
        die(str(e))
    say(f"blocked: {path}  (even inside a granted folder)")
    return 0


def cmd_forget(args) -> int:
    refuse_inside()
    path = policy.norm(args.path)
    with policy.edit("cli", f"forget {path}") as p:
        ok = policy.remove_folder(p, path)
    say(f"removed from the folder list: {args.path}" if ok else f"not in the folder list: {args.path}")
    return 0 if ok else 1


def cmd_backend(args) -> int:
    refuse_inside()
    if not args.name:
        print(policy.load()["backend"])
        return 0
    with policy.edit("cli", f"backend {args.name}") as p:
        p["backend"] = args.name
    say(f"backend: {args.name}")
    return 0


def cmd_engine(args) -> int:
    refuse_inside()
    from . import container
    if args.name:
        with policy.edit("cli", f"engine {args.name}") as p:
            p["container"]["engine"] = args.name
    pol = policy.load()
    name, found = container.engine(pol), container.installed()
    if not args.name:
        print(name)
        return 0
    say(f"container engine: {name}" + (" (chosen by llmc: podman if it is installed, else docker)"
                                       if args.name == "auto" else ""))
    if not found[name]:
        say(_c(YELLOW, "note: ") + f"{name} is not installed on this machine.")
    return 0


def cmd_tool(args) -> int:
    refuse_inside()
    pol = policy.load()
    b = args.backend or pol["backend"]
    rows = tools.native_listing(pol) if b == "native" else tools.container_listing(pol)
    if not args.name:
        print(f"tools of the {b} backend:")
        for r in rows:
            mark = "on " if r["enabled"] else "off"
            gone = "" if r["present"] else "  (not installed on this machine)"
            print(f"  [{mark}] {r['id']:<11} {r['label']}: {r['about']}{gone}")
        if b == "native":
            for c in pol["native"]["custom_tools"]:
                print(f"  [{'on ' if c['enabled'] else 'off'}] {c['path']}")
        elif pol["container"]["packages"]:
            print("  extra packages: " + ", ".join(pol["container"]["packages"]))
        return 0
    if args.state not in ("on", "off"):
        die("usage: llmc tool NAME on|off")
    on = args.state == "on"
    if args.name not in [r["id"] for r in rows]:
        die(f"no tool named {args.name} in the {b} backend. `llmc tool` lists them.")
    with policy.edit("cli", f"tool {b}/{args.name} {args.state}") as p:
        p[b]["tools"][args.name] = on
    say(f"{b} tool {args.name}: {args.state}")
    return 0


def cmd_package(args) -> int:
    refuse_inside()
    bad = [n for n in args.names if not policy.package_ok(n)]
    if bad:
        die(f"not a Debian package name: {', '.join(bad)}")
    with policy.edit("cli", f"package {args.action} {' '.join(args.names)}") as p:
        cur = set(p["container"]["packages"])
        cur = cur | set(args.names) if args.action == "add" else cur - set(args.names)
        p["container"]["packages"] = sorted(cur)
    say("container packages: " + (", ".join(policy.load()["container"]["packages"]) or "(none)"))
    return 0


def cmd_skill(args) -> int:
    refuse_inside()
    if args.action and not args.paths:
        die("usage: llmc skill add|remove PATH…")
    missing = []
    if args.action == "add":
        paths = [skills.check(p) for p in args.paths]
        with policy.edit("cli", f"skill add {' '.join(paths)}") as p:
            p["skills"] = sorted(set(p["skills"]) | set(paths))
    elif args.action == "remove":
        paths = [policy.norm(p) for p in args.paths]
        missing = [p for p in paths if p not in policy.load()["skills"]]
        with policy.edit("cli", f"skill remove {' '.join(paths)}") as p:
            p["skills"] = [s for s in p["skills"] if s not in paths]
    for m in missing:
        say(f"not in the skills list: {m}")
    rows = skills.listing(policy.load())
    if not rows:
        print("skills: none. Add a skill's folder or a folder of skills:  llmc skill add ~/.agents/skills")
    for r in rows:
        print(f"  {r['path']}: " + (", ".join(r["skills"]) or "no skill found")
              + (f"  (left out, the name is taken: {', '.join(r['left_out'])})" if r["left_out"] else ""))
    if args.action and rows:
        say("Copied into the sandbox's Freehand when a sandbox starts.")
    return 1 if missing else 0


def cmd_show(args) -> int:
    """Print exactly what would be enforced: the Seatbelt profile or the podman/docker command."""
    refuse_inside()
    pol = policy.load()
    b = args.backend or pol["backend"]
    cwd = os.path.realpath(os.getcwd())
    if b == "native":
        from . import native
        inst = prep.freehand_install()
        profile, _ = native.build(pol, cwd, dict(os.environ), extra_ro=inst["roots"] if inst else [],
                                  no_write=prep.host_code())
        print(profile, end="")
    else:
        from . import container
        try:
            cmd = container.run_args(pol, cwd, ["freehand"], dict(os.environ), prep.dirs("container"), tty=True)[0]
        except container.ContainerError as e:
            die(str(e))
        print(container.containerfile(pol))
        print("# ---- run")
        print(" ".join(cmd))
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    commands = {"run", "shell", "exec", "ui", "ls", "allow", "block", "forget", "backend", "engine", "tool",
                "package", "skill", "show", "setup", "build", "doctor", "requests"}
    if argv[:1] == ["help"]:
        argv = ["--help"]
    # `llmc`, `llmc -p "task"`, `llmc -c`: anything that is not one of ours goes to Freehand inside the sandbox.
    if not argv or (argv[0] not in commands and argv[0] not in ("-h", "--help", "--version")):
        argv = ["run", "--"] + argv
    ap = argparse.ArgumentParser(prog="llmc", description="Run Freehand in a sandbox whose permissions you manage "
                                 "from outside. Without a command: start Freehand, sandboxed, in this folder.")
    ap.add_argument("--version", action="version", version=f"llmc {__version__}")
    sub = ap.add_subparsers(dest="cmd")

    def runner(name: str, help_: str):
        s = sub.add_parser(name, help=help_)
        s.add_argument("--backend", choices=policy.BACKENDS, help="use this backend for one run")
        s.add_argument("--grant", choices=("rw", "ro"), help="grant the current folder without asking")
        s.add_argument("rest", nargs=argparse.REMAINDER)
        return s

    runner("run", "start Freehand in the sandbox (arguments after -- go to freehand)")
    runner("shell", "a shell inside the sandbox, to see what the model sees")
    runner("exec", "run one command inside the sandbox: llmc exec -- ls ~")
    s = sub.add_parser("ui", help="open the permissions page in your browser")
    s.add_argument("--port", type=int, default=0)
    s.add_argument("--no-open", action="store_true", help="print the address instead of opening a browser")
    s.add_argument("--stop", action="store_true", help="stop the page's server")
    s.add_argument("--foreground", action="store_true", help="serve in this terminal until Ctrl+C")
    sub.add_parser("ls", help="show the folder list and settings")
    s = sub.add_parser("allow", help="grant a folder: read-write, or --ro for read-only")
    s.add_argument("path")
    s.add_argument("--ro", action="store_true")
    s = sub.add_parser("block", help="block a folder or file, even inside a granted folder")
    s.add_argument("path")
    s = sub.add_parser("forget", help="remove a path from the folder list")
    s.add_argument("path")
    s = sub.add_parser("backend", help="show or choose the backend: container or native")
    s.add_argument("name", nargs="?", choices=policy.BACKENDS)
    s = sub.add_parser("engine", help="container: show or choose what runs it: auto, podman or docker")
    s.add_argument("name", nargs="?", choices=policy.ENGINES)
    s = sub.add_parser("tool", help="list tools, or switch one: llmc tool node on")
    s.add_argument("name", nargs="?")
    s.add_argument("state", nargs="?")
    s.add_argument("--backend", choices=policy.BACKENDS)
    s = sub.add_parser("package", help="container: add or remove extra apt packages")
    s.add_argument("action", choices=("add", "remove"))
    s.add_argument("names", nargs="+")
    s = sub.add_parser("skill", help="list the skills handed to the sandbox's Freehand, or add or remove a folder")
    s.add_argument("action", nargs="?", choices=("add", "remove"))
    s.add_argument("paths", nargs="*", metavar="PATH", help="a skill's folder, or a folder of skills")
    s = sub.add_parser("show", help="print what is enforced: the sandbox profile or the container command")
    s.add_argument("--backend", choices=policy.BACKENDS)
    sub.add_parser("setup", help="container: create the podman machine if needed (docker: check it runs) and build the image")
    sub.add_parser("build", help="container: build the image now")
    s = sub.add_parser("doctor", help="prove the sandbox holds: try to break out and report")
    s.add_argument("--backend", choices=policy.BACKENDS)
    sub.add_parser("requests", help="list what the sandbox has asked for")
    args = ap.parse_args(argv)

    try:
        if args.cmd in ("run", "shell", "exec"):
            rest = [a for a in args.rest]
            if rest[:1] == ["--"]:
                rest = rest[1:]
            if args.cmd == "run":
                cmd = ["freehand"] + rest
            elif args.cmd == "shell":
                cmd = ["/bin/bash", "-l"] if not rest else rest
            else:
                if not rest:
                    die("usage: llmc exec -- COMMAND [ARGS]")
                cmd = rest
            return launch(cmd, args.backend, args.grant, quiet=args.cmd == "exec")
        if args.cmd == "ui":
            refuse_inside()
            from . import ui
            return ui.serve(args.port, not args.no_open, foreground=args.foreground, stop=args.stop)
        if args.cmd in ("setup", "build"):
            refuse_inside()
            from . import container
            try:
                return container.setup(policy.load(), machine=args.cmd == "setup")
            except container.ContainerError as e:
                die(str(e))
        if args.cmd == "doctor":
            refuse_inside()
            from . import doctor
            return doctor.run(args.backend)
        if args.cmd == "requests":
            refuse_inside()
            from . import requests_
            for r in requests_.pending():
                print(f"{r['id']}  {r['access']}  {r['path']}  {r['reason']}")
            return 0
        return {"ls": cmd_ls, "allow": cmd_allow, "block": cmd_block, "forget": cmd_forget, "backend": cmd_backend,
                "engine": cmd_engine, "tool": cmd_tool, "package": cmd_package, "skill": cmd_skill, "show": cmd_show}[args.cmd](args)
    except policy.PolicyError as e:
        die(str(e))
    except KeyboardInterrupt:
        return 130
