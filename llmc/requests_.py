"""Requests for access that the sandbox files with `llmc-request`. Everything read here was written by the model:
it is treated as text to show a person, never as something to act on without them."""
from __future__ import annotations

import os
import re

from . import policy, prep

NAME = re.compile(r"^[0-9]{1,12}-[0-9]{1,10}\.req$")


def _dir() -> str:
    return str(prep.dirs("native")["requests"])


def _clean(s: str, n: int) -> str:
    return "".join(c if c.isprintable() else " " for c in s)[:n].strip()


def pending(limit: int = 50) -> list[dict]:
    out = []
    try:
        names = sorted(n for n in os.listdir(_dir()) if NAME.match(n))
    except OSError:
        return out
    pol = policy.load()
    for name in names[-limit:]:
        try:
            fd = os.open(os.path.join(_dir(), name), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            continue
        try:
            st = os.fstat(fd)
            import stat
            if not stat.S_ISREG(st.st_mode):
                continue
            raw = os.read(fd, 4096).decode("utf-8", "replace")
        except OSError:
            continue
        finally:
            os.close(fd)
        lines = raw.split("\n")
        if len(lines) < 2 or lines[0] not in ("rw", "ro"):
            continue
        asked = _clean(lines[1], 1024)
        if not asked.startswith("/"):
            continue
        item = {"id": name[:-4], "access": lines[0], "asked": asked, "reason": _clean(" ".join(lines[2:]), 300),
                "time": st.st_mtime, "problem": None}
        try:
            item["path"] = policy.norm(asked)            # the real target, should the path go through a symlink
            policy.check_grant(item["path"], lines[0])
            item["current"] = policy.effective(pol, item["path"])
        except policy.PolicyError as e:
            item.setdefault("path", asked)
            item["problem"] = str(e)
            item["current"] = "none"
        out.append(item)
    return out


def resolve(req_id: str, action: str, who: str) -> str:
    """action: 'rw', 'ro' (grant that, whatever was asked) or 'dismiss'."""
    item = next((r for r in pending(1000) if r["id"] == req_id), None)
    if not item:
        raise policy.PolicyError("That request is no longer there.")
    msg = "dismissed"
    if action in ("rw", "ro"):
        if item["problem"]:
            raise policy.PolicyError(item["problem"])
        with policy.edit(who, f"grant {action} {item['path']} (requested from the sandbox: {item['reason'][:120]})") as p:
            policy.set_folder(p, item["path"], action)
        msg = f"granted {action}"
    elif action != "dismiss":
        raise policy.PolicyError("Unknown action.")
    else:
        policy.audit(who, f"dismissed request for {item['path']}")
    try:
        os.unlink(os.path.join(_dir(), req_id + ".req"))
    except OSError:
        pass
    return msg
