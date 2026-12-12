# llmc

Run [Freehand](https://github.com/microsoft/FreeHand) inside a sandbox. You decide which folders and tools it gets,
from a page in your browser or from the command line; the model inside can ask for more but cannot grant it.

Freehand itself has no sandbox: the model's commands run as you. `llmc` puts the boundary around the whole of
Freehand, so the model, its shell commands and everything they start see only what you granted.

```
cd ~/git/my-project
llmc                 # Freehand, sandboxed, in this folder (asks once whether to grant the folder)
llmc ui              # the permissions page
llmc doctor          # start a sandbox and try to break out of it; reports what held
```

## Install

```
uv tool install -e ~/git/llmC        # puts `llmc` on your PATH; standard library only, no dependencies
llmc setup                           # container backend, once: podman machine + image (not needed for native)
```

Needs macOS, Freehand on your PATH, and for the container backend [podman](https://podman.io).

## What the sandbox gets

| | |
|---|---|
| **Folders** | Only the ones in your list, each *read and write*, *read only* or *blocked*. The most specific entry wins, so you can grant `~/git/app` and block `~/git/app/secrets` or `~/git/app/.env`. |
| **A home of its own** | `~/.llmc/sandbox/`: its `$HOME`, its own Freehand home (sessions, settings), temp files. Not your home. |
| **Tools** | Native: this Mac's programs, per location (Homebrew, `/usr/local`, nvm, pyenv, …), read-only. Container: Linux packages built into the image (node, uv, go, …, plus any Debian package you name). |
| **Skills** | Your skills are not in the sandbox's Freehand home. List a skill's folder or a folder of skills (`llmc skill add ~/.agents/skills`, or the page) and a copy is put there at each start. A project's own `.agents/skills` comes with its folder. |
| **Environment** | Empty except terminal basics and the variables you name. Your shell's secrets are not inherited. |
| **Sign-in** | The API keys saved by `freehand login` are copied into the sandbox's Freehand (a switch). Hooks, MCP servers and the ChatGPT sign-in stay outside. |
| **Network** | The internet. Not this Mac's `localhost` unless you switch it on. |

Never reachable, whatever the list says: the rest of your home, `~/.llmc` outside `sandbox/` (the permissions
themselves), your real `~/.freehand`, and write access to llmc's and Freehand's own code. Your home folder or a
parent of it cannot be granted at all.

## Two backends, one set of permissions

**Container** (default). A Linux container under podman. Granted folders are mounted at the same path they have on
the Mac; anything else does not exist inside. Strongest separation. Tools are Linux ones, so a project's macOS-built
`node_modules` or `.venv` will not run there. `apt-get install` works inside but is gone when the session ends; add
packages that should stay in the page or with `llmc package add NAME`.

**macOS sandbox** (`llmc backend native`). Freehand runs directly on the Mac under the system sandbox
(`sandbox-exec`), with a generated profile that denies everything and then allows the system, the tool locations
you switched on, and your folder list. Starts instantly and uses the tools you already have. Besides files it also
keeps out the keychain, the clipboard, `open`/AppleScript, other processes and unix sockets (ssh-agent, podman).

Switch per run with `llmc run --backend native`, or for good in the page. `llmc show` prints exactly what is
enforced: the sandbox profile, or the image recipe and podman command.

## The permissions page

`llmc ui` starts a small server on 127.0.0.1 and opens it. There you add, change and remove folders (with the Mac's
folder chooser), pick the backend, switch tools and options, see running sandboxes and whether they started before
your last change, answer requests from inside, run the break-out check and read the log of changes.

It runs on the host, outside every sandbox. The address carries a random key kept in `~/.llmc/ui.json`, which no
sandbox can read; the server answers only requests addressed to 127.0.0.1 that carry the key; and by default a
sandbox cannot connect to the Mac's localhost in the first place. `llmc ui --stop` stops it.

Changes apply to sandboxes started from now on. A running one keeps the rules it started with: quit Freehand and
run `llmc -c` to continue the same session under the new rules.

### When the model needs more

Inside the sandbox there is one extra command:

```
llmc-request rw /Users/you/git/other-repo "need to read the shared schema"
```

It files a request. Nothing changes until you approve it in the page (you can grant read-only when read-write was
asked) or with `llmc allow`. The model is told about this in its instructions.

## Command line

```
llmc [freehand arguments]        start Freehand in the sandbox:  llmc -p "fix the failing test",  llmc -c
llmc run --backend native -- …   the same, choosing the backend for one run (--grant rw|ro: do not ask)
llmc shell                       a shell inside the sandbox, to see what the model sees
llmc exec -- CMD                 one command inside the sandbox
llmc allow PATH [--ro]           grant a folder          llmc block PATH     hide a path inside a granted folder
llmc forget PATH                 remove an entry         llmc ls             show everything
llmc backend [container|native]  llmc tool [NAME on|off] llmc package add|remove NAME…
llmc skill [add|remove PATH…]    the skills handed to Freehand inside: a skill's folder, or a folder of skills
llmc requests                    what the sandbox asked for
llmc show                        the generated profile / container command
llmc doctor [--backend B]        plant secrets, start a sandbox, try to get out, report
llmc setup | build               container: create the podman machine / build the image now
```

## What it does not do

- **It does not stop the model sending out what it can read.** The internet is reachable, because the model's API
  is there. Grant only folders whose contents may leave the machine.
- **The model can read the API key it runs on**: Freehand needs it in the same place the commands run.
- **What the model writes is there when you come back.** A script, a `Makefile`, a `package.json` in a read-write
  folder runs with your permissions when *you* run it. llmc keeps `.git/hooks` and `.git/config` read-only in
  repositories that exist when the sandbox starts (they run without you asking, e.g. from a shell prompt that
  calls `git status`); read the rest of a diff before running it, as you would a pull request.
- **Not a defence against kernel or hypervisor bugs.** The container's VM is given `/Users` by podman (the
  container is not); the native backend relies on macOS's `sandbox-exec`, which Apple marks as deprecated though
  the system and browsers are built on the same mechanism.
- Native backend, small print: the sandbox can write to other terminal windows' ttys, and a program whose output
  you redirect to a file *outside* the granted folders may fail to start (node does).

## Files

```
~/.llmc/policy.json     the permissions (0600; no sandbox can read or write it)
~/.llmc/audit.log       every change: when, from the page or the command line, what
~/.llmc/sandbox/        everything the sandbox owns: home-native/, home-container/, freehand/, tmp/, requests/
~/.llmc/skills.json     which skills in the sandbox's Freehand home llmc copied there (the rest are its own)
~/.llmc/ui.json         the running page's port and key
```

Never start plain `freehand` with `FREEHAND_HOME=~/.llmc/sandbox/freehand`: the model can write that folder's
settings, hooks included.

## Tests

```
python3 -m unittest discover -s tests      # policy rules, request handling, the page's server, live macOS sandbox escapes
llmc doctor && llmc doctor --backend native
```
