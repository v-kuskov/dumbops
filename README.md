# pi-dumbops

Deterministic "gate for bash" for pi: hard-blocks broad recursive scans of
whole filesystems, drive roots, home directories, and UNC shares before the
`bash` tool runs them, returning an actionable reason so the model can
self-correct. No config, no prompts, no classifier, no UI.

The gate is intentionally narrow: only whole-filesystem-scale recursive scans
are blocked. Ordinary developer commands and even merely long-running commands
are left alone.

## Behaviour

The extension registers a `tool_call` handler. When `event.toolName === "bash"`
and `event.input.command` is a non-empty string, the analyzer parses the command
into a shell AST (with error recovery for malformed input) and walks every
simple command with its cwd, returning `{ block: true, reason }` if any of them
performs a broad recursive scan.
Non-bash tools and all other commands pass through untouched.

### Blocked: broad recursive scans

Recursive scans/copies/archives are blocked only when their target resolves to:

- a filesystem root (`/`), drive root (`C:/`, `C:`, `D:\`), or MSYS/Cygwin/WSL
  mount root (`/c`, `/cygdrive/c`, `/mnt/c`)
- the home directory (`~`, `$HOME`, `${HOME}`, `%USERPROFILE%`, resolved
  `HOME`/`USERPROFILE`), or its parent (`/home`, `/Users`, `C:/Users`)
- a UNC share (`//server/share`)
- `/proc` or `/sys`
- a rooted glob whose first path segment contains wildcards (`/*`, `C:/*`, `/et*`) or a broad current directory (when the command defaults to
  cwd and cwd itself is one of the above)

Covered commands: `grep`/`egrep`/`fgrep` with recursion, `rg`, `find`, `fd`,
`du`, `tree`, `ls -R`, `ag`, `ack`, `sift`, `ugrep`, `pt`, `updatedb`, `tar`
with create, `cp`/`mv -r`, `rsync -a`, `chmod`/`chown`/`chgrp -R`, and Windows
wrappers (`cmd dir /s`, PowerShell `Get-ChildItem`/`gci -Recurse`) when their target
is broad. Wrapper prefixes (`sudo`, `env`, `command`, `nohup`, `time`, `exec`,
`nice`, `builtin`, `npx`) are unwrapped before checking. `cd`/`pushd` targets are
tracked across stages of a compound command, so `cd / && find .` is blocked.

`--help` and `--version` (and `-V` where it means version/help) are never
blocked when they appear as option flags; the same text used as a pattern or
option value (e.g. `grep -r -e --help /`) is still checked.

### Allowed

Everything else, including:

- non-recursive searches (`grep foo file`, `ls /`, `cat /etc/hosts`)
- recursive scans scoped to the project, subdirectories, `/tmp`, ordinary
  outside paths, parent directories (unless they resolve to a broad target such
  as the home directory), and sibling directories
- commands that are long-running by nature: `git log`, `git commit`, `sleep`,
  `tail -f`, `watch`, dev servers (`npm start`, `vite`, `--watch`), interactive
  tools, `while` loops, `yes`, `dd`, `ping`

## Accepted limitations

- Heuristic, not a sandbox: it only inspects command text before execution.
- `bash -c`, variable-indirected commands, `xargs`, shell functions, and aliases
  can bypass the gate.
- The `bash` tool only; other tools and non-bash shells are not checked.
- Path resolution is static; dynamically built paths (`$DIR/...`, `$(...)`) are
  not blocked, and symlinks are not resolved. `cd`/`pushd` with a dynamic target
  or `cd -`/`popd` leaves the cwd unknown, so later relative scans are not blocked.
- Malformed shell syntax falls back to clear textual matches only.

## Install / development

```sh
npm install
npm test
npx tsc --noEmit
```

Register as a pi package (contains `pi.extensions: ["index.ts"]`).

## License

MIT
