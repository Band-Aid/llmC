"""Skills: the instruction folders (a SKILL.md each, the Agent Skills format) handed to the Freehand inside.

Freehand looks for a person's skills in its own home, and the sandbox's Freehand home starts without any. The policy
lists folders on the host: a skill, or a folder of skills such as ~/.agents/skills. Before a sandbox starts each one
is copied into the sandbox's Freehand home, so both backends get them the same way and the originals are never
inside. (A project's own .agents/skills and .freehand/skills need none of this: they come with the granted folder.)
"""
from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

from . import policy, prep

# Not part of a skill, and not copied: .git can hold a remote's address with a token in it.
SKIP = (".git", ".DS_Store", "__pycache__")


def _has(folder: str) -> bool:
    return os.path.isfile(os.path.join(folder, "SKILL.md"))


def found(path: str) -> list[tuple[str, str]]:
    """(name, folder) of the skills one entry of the list stands for: the folder itself when it has a SKILL.md,
    otherwise each folder directly inside that has one. Inside a folder of skills a link to a skill is followed
    (installers place them that way); hidden entries are not skills."""
    if _has(path):
        return [(os.path.basename(path), path)] if os.path.basename(path) else []
    try:
        names = sorted(e.name for e in os.scandir(path))
    except OSError:
        return []
    return [(n, os.path.realpath(os.path.join(path, n))) for n in names
            if not n.startswith(".") and _has(os.path.join(path, n))]


def check(path: str) -> str:
    """The path as it is stored, or the reason it cannot be a source of skills."""
    path = policy.norm(path)
    if policy.is_within(path, str(policy.home())):
        raise policy.PolicyError(f"{path} is inside {policy.home()}, which is llmc's own.")
    if not os.path.isdir(path):
        raise policy.PolicyError(f"{path} is not a folder.")
    if not found(path):
        raise policy.PolicyError(f"{path} has no SKILL.md, and neither has a folder directly inside it. Name a "
                                 "skill's folder, or a folder of skills (~/.agents/skills).")
    return path


def plan(pol: dict) -> tuple[dict[str, str], list[str]]:
    """{name: folder} of the skills the list amounts to right now, and notes about entries that add nothing."""
    chosen: dict[str, str] = {}
    notes = []
    for path in pol["skills"]:
        got = found(path)
        if not got:
            notes.append(f"{path} is in the skills list but has no SKILL.md in it or directly below it.")
        for name, src in got:
            if chosen.setdefault(name, src) != src:
                notes.append(f"two skills are named {name}: {chosen[name]} is used, {src} is left out.")
    return chosen, notes


def listing(pol: dict) -> list[dict]:
    """The list for the page and the command line: per entry, the skills it gives and the ones another entry
    already gave under the same name."""
    chosen, _ = plan(pol)
    rows = []
    for path in pol["skills"]:
        got = found(path)
        rows.append({"path": path, "skills": [n for n, src in got if chosen.get(n) == src],
                     "left_out": [n for n, src in got if chosen.get(n) != src]})
    return rows


def _snapshot(root: str) -> dict[str, tuple]:
    """What a skill folder holds, as far as a copy has to match it. Links are recorded as links, never followed:
    a link out of a skill must not carry what it points at into the sandbox."""
    out: dict[str, tuple] = {}
    stack = [""]
    while stack:
        rel = stack.pop()
        with os.scandir(os.path.join(root, rel)) as it:
            for e in it:
                if e.name in SKIP:
                    continue
                r = os.path.join(rel, e.name)
                if e.is_symlink():
                    out[r] = ("link", os.readlink(e.path))
                elif e.is_dir(follow_symlinks=False):
                    out[r] = ("dir",)
                    stack.append(r)
                elif e.is_file(follow_symlinks=False):
                    st = e.stat(follow_symlinks=False)
                    out[r] = ("file", st.st_size, st.st_mtime_ns, st.st_mode & 0o111)
    return out


def _copy(src: str, dst: str, snap: dict[str, tuple]) -> None:
    os.mkdir(dst)
    for rel in sorted(snap):                              # a folder sorts before what is in it
        if snap[rel][0] == "dir":
            os.mkdir(os.path.join(dst, rel))
        elif snap[rel][0] == "link":
            os.symlink(snap[rel][1], os.path.join(dst, rel))
        else:
            shutil.copy2(os.path.join(src, rel), os.path.join(dst, rel), follow_symlinks=False)


def _remove(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path)


def sync(pol: dict, dest: Path) -> list[str]:
    """Make *dest* (the skills folder of the sandbox's Freehand) hold a copy of every listed skill and none that
    left the list. Returns notes for the person.

    The sandbox can write this folder: it may keep skills of its own there, which stay (which names are llmc's is
    recorded on the host, in ~/.llmc/skills.json), and it may have changed a copy or left a link where one goes.
    A copy that no longer matches its original in names, sizes or times is replaced, and nothing is written
    through a link found here."""
    chosen, notes = plan(pol)
    record = policy.home() / "skills.json"
    old = [n for n in prep._read_json(record).get("copied") or []
           if isinstance(n, str) and n and n == os.path.basename(n) and n not in (".", "..")]
    if not chosen and not old:
        return notes
    try:
        if dest.is_symlink():
            dest.unlink()
        dest.mkdir(parents=True, exist_ok=True)
        for name in old:
            if name not in chosen:
                _remove(dest / name)
    except OSError as e:
        return notes + [f"the sandbox's skills folder could not be prepared ({e})."]
    for name, src in chosen.items():
        target = dest / name
        try:
            snap = _snapshot(src)
            if target.is_dir() and not target.is_symlink() and _snapshot(str(target)) == snap:
                continue
            stage = tempfile.mkdtemp(prefix="skill-", dir=policy.home())      # built where no sandbox can reach
            try:
                _copy(src, os.path.join(stage, name), snap)
                _remove(target)
                os.rename(os.path.join(stage, name), target)
            finally:
                shutil.rmtree(stage, ignore_errors=True)
        except OSError as e:
            notes.append(f"the skill {name} could not be copied from {src} ({e}).")
    prep._write_json(record, {"copied": sorted(chosen)})
    return notes
