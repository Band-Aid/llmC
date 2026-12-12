"""Turn (policy, backend, folder, command) into the process to start. Shared by `llmc run` and the self-test."""
from __future__ import annotations

import os
from pathlib import Path

from . import policy, prep, skills


class RunError(RuntimeError):
    pass


def prepare(pol: dict, backend: str, cwd: str, argv: list[str], host_env: dict[str, str], run_id: str,
            quiet: bool = False, tty: bool = False) -> tuple[list[str], dict[str, str], list[Path], dict]:
    """(command, environment, files to delete afterwards, notes)."""
    try:
        d = prep.prepare(pol, backend, cwd)
    except OSError as e:
        raise RunError(f"the sandbox's own folders under {policy.sandbox_root()} could not be prepared ({e}).") from e
    skill_notes = skills.sync(pol)
    if backend == "native":
        from . import native
        if not os.path.exists(native.SANDBOX_EXEC):
            raise RunError("the native backend needs macOS (/usr/bin/sandbox-exec). Use:  llmc backend container")
        extra: list[str] = []
        inst = prep.freehand_install()
        if argv and argv[0] == "freehand":
            if not inst:
                raise RunError("freehand is not on your PATH. Install it first (uv tool install freehand-ai).")
            argv = [inst["exe"]] + argv[1:]
        if inst:
            extra = inst["roots"]
        profile, info = native.build(pol, cwd, host_env, extra_ro=extra, no_write=prep.host_code())
        runs = policy.home() / "runs"
        runs.mkdir(parents=True, exist_ok=True)
        prof_path = runs / f"{run_id}.sb"
        prof_path.write_text(profile)
        return native.command(str(prof_path), argv), info["env"], [prof_path], {**info, "skills": skill_notes}
    from . import container
    try:
        cmd, info = container.build_run(pol, cwd, argv, host_env, d, quiet=quiet, tty=tty,
                                        name=f"llmc-{run_id}")
    except container.ContainerError as e:
        raise RunError(str(e)) from e
    return cmd, dict(host_env), [], {**info, "skills": skill_notes}
