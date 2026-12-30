# How AgentMCP is built

This explains the first version: what each file does, and why the less obvious choices were made.

## The path of one check

```
cli.py / server.py  →  service.py  →  snapshot.py          read the Python files
                                   →  scanners/bandit.py   find warnings
                                   →  matching.py          compare with the starting copy
                                   →  CheckReport
```

| File | Job |
|---|---|
| `models.py` | The records passed between the parts. `Finding` is the format for every scanner's warnings. |
| `snapshot.py` | Reads the project's Python files. Saves and loads the starting copy (SQLite). |
| `scanners/base.py` | What a scanner must provide. New scanners follow this. |
| `scanners/bandit.py` | Runs Bandit and turns its JSON into `Finding` records. |
| `matching.py` | Decides which warnings are new. It opens no files, so it is easy to test. |
| `service.py` | Joins the parts. The command line and the server both use it. |
| `cli.py` | Commands for the developer: `baseline`, `check`, `serve`. |
| `server.py` | MCP tools for the agent: `check_project`, `list_existing_warnings`. |

## Rule 1: a failed check never looks clean

Every result has a status: `ok`, `partial` (some files not checked) or `failed`. Only `ok` can say "No new warnings".

Bandit's exit code is not enough. It returns 0, meaning success, even when it skipped a file with a syntax error. So we also read its `errors` list, and check that every file we asked for appears in its answer.

Old warnings in a file that could not be checked are listed as `not_checked`, not `resolved`.

## Rule 2: the agent cannot easily hide a problem

| Trick | What stops it |
|---|---|
| Make a new starting copy, so new warnings become old | There is no MCP tool for it, and the copy is stored outside the project |
| Write `# nosec` | Bandit runs with `--ignore-nosec`; the warning stays and is marked `suppressed` |
| Add a `.bandit` settings file | We give Bandit file names, not a folder, so it does not look for one |
| Add a project file named `bandit.py` | Python runs with `-I`, so it does not import from the project |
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

## Known limits

- **An agent that can run commands could run `agentmcp baseline --replace` itself.** Every report shows when the starting copy was made, so compare that with when you made it. You can also deny the command in Claude Code's permission settings.
- "Resolved" means Bandit no longer reports the warning. It does not prove a good repair; that is the week 22 work.
- `list_existing_warnings` shows the starting copy's list. Some of those may have been fixed since.
- Code edited around a warning, but not in the warned statement itself, does not make the warning "changed".
- If a file could not be checked when the starting copy was made, its old warnings will later be shown as new.
- The database contains source code, and Bandit's password warnings quote the password. Do not share the database. Hiding keys comes with the Betterleaks work.
- Changing the Bandit version can change its warnings, so the version is fixed. Make new starting copies after an upgrade.

## Where records are kept

- Windows: `%LOCALAPPDATA%\agentmcp`
- Linux and macOS: `~/.local/share/agentmcp`, or `$XDG_DATA_HOME/agentmcp`

Set `AGENTMCP_DATA_DIR` to use another folder.
