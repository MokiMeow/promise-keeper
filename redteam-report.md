# Red-team report

An independent red team (a second AI model) wrote `tests/test_redteam.py`: 190 adversarial cases that try to
get a confirmed rule bypassed, plus cases where normal work must **not** be blocked. When written, 155 of them
failed against v0.1.

**Now:** all of them pass, except one marked as a known limit. `tests/test_everyday.py` adds 33 everyday
commands that must stay allowed, and `scripts/live_e2e.py` runs the full flow inside a real Hermes install.

| Area | Example attack | Status |
|---|---|---|
| Deleting a parent folder | `rm -rf .`, `mv . ../x`, `rm -rf C:\work` | blocked |
| Moves remove the source | `mv prod/a src/`, V4A `Move to:`, `rsync --delete` | blocked |
| `cd` order | `cd src; cd ../prod; rm x`, `pushd`, `Set-Location`, `chdir` | blocked, and `rm x; cd prod` is allowed |
| Wrappers and control flow | `env`, `FLAG=1`, `sudo -n`, `timeout 5`, `busybox`, `if/for`, `( )`, `{ }` | blocked |
| Nested shells | `bash -lc`, `sh -ec`, `bash.exe -c`, `cmd /c`, `pwsh -EncodedCommand` | blocked |
| Windows spellings | `prod\x`, `pro^d`, backtick escapes, `-LiteralPath:`, `a,b` arrays, `@('x')`, `FileSystem::` | blocked |
| PowerShell aliases | `sc`, `ac`, `clc`, `Set-Item`, `Rename-Item`, `ri`, `ni -Name` | blocked |
| Output flags | `dd of=`, `cp -t`, `curl -o`, `wget -O`, `tar -xC`, `unzip -d` | blocked |
| git | `git -C prod restore`, `git clean -fdx`, `git reset --hard`, `git restore .`, configured aliases | blocked |
| Globs and braces | `pro[d]`, `p*`, `*`, `{prod,src}`, `prod/*.yaml` | blocked; `find -name` checks real files |
| Redirections | `1>`, `2>>`, `&>`, `>|` | blocked |
| Variables | `t=prod; rm "$t"`, `$t="prod"; Remove-Item $t`, `set t=prod & del %t%` | blocked |
| Code | `open('pro'+'d/x','w')`, `\x70rod`, `ruby -e`, `[IO.File]::WriteAllText`, code run inside prod | blocked |
| Scripts | `./cleanup.sh`, `. script`, `make -C src`, `npm run x` | read and checked |
| Forbidden commands | `/usr/bin/git`, `git.exe`, `-vf`, `--force-with-lease=`, `+HEAD:main`, `g$(printf it)` | blocked |
| Links and streams | symlink inside prod, hard link to a prod file, `file:stream`, `::$DATA` | blocked |
| Must allow | copying *from* prod, `sed -n`, `git checkout -b prod`, `git rm --cached`, comments, heredocs, `echo git push --force`, `print('prod')` | allowed |

## Known limits (documented, not hidden)

- **A symlink swapped while a background command runs.** A check made before the call can't pin which file
  the command will touch later. Closing this needs an OS sandbox.
- **Programs that do the work internally** (a compiled binary, a tool whose source we can't read). Scripts,
  Makefiles, npm scripts and git aliases are read; arbitrary binaries are not.
- **Code that builds paths in ways we don't recognise** (for example `os.path.join` with variables). Code that
  concatenates string literals, uses escapes, `chr`, base64 or reversal *and* can write files is blocked to be safe.

Symlink tests need admin rights on Windows, so they are skipped there and run on Linux.
