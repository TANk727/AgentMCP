# How AgentMCP is built

This explains the version so far: what each file does, and why the less obvious choices were made.

## The path of one check

```
cli.py / server.py  →  service.py  →  snapshot.py          read the text files
                                   →  scanners/            find warnings (four scanners, at the same time)
                                   →  privacy.py           hide passwords and keys
                                   →  matching.py          compare with the starting copy
                                   →  CheckReport
```

| File | Job |
|---|---|
| `models.py` | The records passed between the parts. `Finding` is the format for every scanner's warnings. |
| `snapshot.py` | Reads the project's text files. Saves and loads the starting copy (SQLite). |
| `scanners/base.py` | What a scanner must provide. New scanners follow this. |
| `scanners/common.py` | Work every scanner needs, such as running a program. |
| `scanners/bandit.py` | Runs Bandit (problems in Python code) and turns its JSON into `Finding` records. |
| `scanners/betterleaks.py` | Runs Betterleaks (passwords and keys in any text file) and does the same. |
| `scanners/osv.py` | Runs OSV-Scanner (packages with known security holes). |
| `scanners/trivy.py` | Runs Trivy (unsafe settings in Dockerfiles). |
| `tools.py` | Downloads OSV-Scanner and Trivy, and checks that they are the real ones. |
| `setup.py` | The `setup` command: download what is missing, then try it. |
| `privacy.py` | Hides passwords and keys, and makes fingerprints of code. |
| `matching.py` | Decides which warnings are new. It opens no files, so it is easy to test. |
| `service.py` | Joins the parts. The command line and the server both use it. |
| `cli.py` | Commands for the developer: `baseline`, `check`, `connect`, `serve`. |
| `hook.py` | Tells Claude Code about new warnings without being asked. |
| `connect.py` | Adds the hooks to a project's Claude Code settings. |
| `server.py` | MCP tools for the agent: `check_project`, `list_existing_warnings`. |

## Rule 1: a failed check never looks clean

Every result has a status: `ok`, `partial` (some files not checked) or `failed`. Only `ok` can say "No new warnings".

Bandit's exit code is not enough. It returns 0, meaning success, even when it skipped a file with a syntax error. So we also read its `errors` list, and check that every file we asked for appears in its answer.

Betterleaks has a similar trap. Its exit code is the same for "found keys" and "stopped half way", so we read the `state` in its report.

The other two scanners have traps as well:

- **OSV-Scanner** can fail to load its list of security holes and still report every package as safe. So each scan includes one extra package that is certainly unsafe, called a canary (miners took canaries underground to warn them of gas). If it is not reported, we reject the whole answer.
- **OSV-Scanner** leaves out `flask` without a word, and treats `flask>=2.0` as if it were version 2.0. We give a warning called `UNPINNED` for both, because without an exact version nobody can look it up.
- **Trivy** says nothing about a Dockerfile it cannot read. We check that every file is in its answer.

If a scanner is not installed, that matters only when the project has files for it. Then the check is `partial`, and says what to run.

If one scanner fails, the results of the others are still shown, but the status is `partial`.

Old warnings in a file that could not be checked are listed as `not_checked`, not `resolved`.

## Rule 2: the agent cannot easily hide a problem

| Trick | What stops it |
|---|---|
| Make a new starting copy, so new warnings become old | There is no MCP tool for it, and the copy is stored outside the project |
| Write `# nosec` or `betterleaks:allow` | Bandit and Betterleaks are told to ignore such comments; the warning stays and is marked `suppressed` |
| Add a `.bandit` settings file | We give Bandit file names, not a folder, so it does not look for one. Betterleaks does not load settings from the project, and we remove its environment variables |
| Add a project file named `bandit.py` | Python runs with `-I`, so it does not import from the project |
| Add `osv-scanner.toml`, `.trivyignore`, `trivy.yaml` or `#trivy:ignore` comments | Both tools get cleaned copies of the files in a temporary folder, so these have no effect |
| Put code in a folder we skip, such as `venv` | Skipped folders are listed in every report |

## Rule 3: how old and new warnings are matched

Line numbers alone do not work, because adding one line at the top moves everything below it. These steps are tried in order, strictest first:

| Step | Same | Result |
|---|---|---|
| 1 | File, rule, code, and position | existing |
| 2 | File, rule, code | existing (moved inside the file) |
| 3 | Rule, code | moved (to another file) |
| 4 | File, rule, function | changed (the code was edited) |

"Position" comes from Python's `difflib`, which finds the lines that were not edited and where they are now. "Same code" ignores spaces and indentation.

What is left over is **new** (only in the current version) or **resolved** (only in the starting copy).

Each old warning can be used once. If the agent copies an old problem, the original is existing and the copy is new.

`changed` and `moved` are shown to the agent, because an edit may not be a repair, and moving a problem does not fix it.

## Rule 4: passwords and keys never leave the scanner

A tool that finds keys must not spread them. So:

- **In answers:** every password or key is replaced by `<hidden>`, in all warnings from all scanners.
- **In the database:** there is no source code. For lines we need to compare, we keep a fingerprint (HMAC-SHA-256). The same line always gives the same fingerprint, but it cannot be turned back into the line. The random key for it is made on each computer.
- **On the internet:** OSV-Scanner and Trivy check without contacting anyone, so package names stay on this computer. Betterleaks can ask a company whether a key works. We switch that off, because it would send the key.

Fingerprints also solve another problem. If an agent swaps one key for another, both lines look the same once hidden, but their fingerprints differ, so the warning is `changed`.

**`.env` files.** The right repair for a key in the code is to move it to a `.env` file that Git ignores. Such a file is therefore not checked for keys, and is listed under `skipped`. A `.env` file that Git does *not* ignore is checked.

## Rule 5: tell the agent early, but only once

Claude Code can run a program at set moments, called hooks. We use two:

| Moment | Hook | What we do |
|---|---|---|
| After an edit | `PostToolUse` | Add new, changed and moved warnings to what the agent sees |
| Before finishing | `Stop` | Catch files changed another way, such as by a shell command. Show the developer what is still open |

- **Once per session.** Repeating the list after every edit would distract the agent, so we remember what it was told. If a warning goes away and comes back, it is told again. The name we remember has no line number, because edits above it would change that.
- **No endless loop.** A `Stop` hook can make the agent continue. If it is already continuing because of one (`stop_hook_active`), we let it finish.
- **Our own errors do not stop the agent.** Exit code 2 would be an order to the agent, so the hook never uses it. With exit code 1, the developer sees an error and work goes on.
- **Settings are handled with care.** Other settings are kept. If the file cannot be understood, it is not changed.

## Rule 6: do not trust a download

A scanner is a program that runs on the developer's computer. In March 2026 attackers published an infected version of Trivy, 0.69.4 ([advisory](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)). So:

- We use one fixed version of each tool, never "the latest".
- `tools.py` holds the expected SHA-256 of each file. A file that differs by even one bit is refused.

The list of unsafe packages is different, because it changes every day. We keep one copy on the computer and replace it only with `setup --update`. Otherwise an old package could suddenly look like something the agent added, and two runs of the experiment could not be compared. If the list was changed after the starting copy was made, the report has a note about it.

## Known limits

- Automatic warnings work only with Claude Code. Other agents must call `check_project`.
- An agent that can edit files could remove the hooks from the settings.
- **An agent that can run commands could run `agentmcp baseline --replace` itself.** Every report shows when the starting copy was made, so compare that with when you made it. You can also deny the command in Claude Code's permission settings.
- "Resolved" means Bandit no longer reports the warning. It does not prove a good repair; that is the week 22 work.
- `list_existing_warnings` shows the starting copy's list. Some of those may have been fixed since.
- Code edited around a warning, but not in the warned statement itself, does not make the warning "changed".
- If a file could not be checked when the starting copy was made, its old warnings will later be shown as new.
- One password can give two warnings, because Bandit and Betterleaks both look for passwords in Python code.
- Betterleaks does not check some files because of their names, and does not say so. Examples are `.svg` pictures and `poetry.lock`. This cannot be switched off.
- Files that are not text, and other files over 5 MB, are not checked. Large files are listed under `skipped`.
- Hiding works on the passwords and keys the scanners find. One that they miss would still appear if another warning shows that line.
- Removing a key from the code does not make it safe. It must also be cancelled, because Git keeps the old version.
- The list of unsafe packages is only as new as the last `setup --update`. Holes found later are not reported.
- The SHA-256 values prove that a file is the one we chose. They cannot prove that the makers' own release was clean.
- The list of unsafe packages has no fixed SHA-256. We rely on the secure connection to Google's server.
- Only the package files named in `osv.py` are read. Packages in `pyproject.toml` or `package.json` alone are not checked.
- Trivy reports some matters of style too, such as a missing `HEALTHCHECK`. Their severity is `LOW`.
- Changing the version of a scanner can change the warnings, so all versions are fixed. Make new starting copies after an upgrade.

## Where records are kept

- Windows: `%LOCALAPPDATA%\agentmcp`
- Linux and macOS: `~/.local/share/agentmcp`, or `$XDG_DATA_HOME/agentmcp`

Set `AGENTMCP_DATA_DIR` to use another folder.
