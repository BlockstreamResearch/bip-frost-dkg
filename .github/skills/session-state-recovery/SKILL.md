---
name: session-state-recovery
description: Recovers, resumes, and validates Copilot session state, CLI logs, and durable handoff artifacts while detecting context drift.
---
# Session State Recovery (GH-600 Domain 3)

Use this playbook when a session must continue, when an agent seems to be using stale context, or
when you need to prove *what a session knew and when*.

## 1. Locate state and logs (`~/.copilot/`)
- `~/.copilot/session-state/<id>/events.jsonl` — the session's own event stream.
- `~/.copilot/session-store.db` — indexed, queryable session database.
- `~/.copilot/logs/process-{timestamp}-{pid}.log` — one process log per run.
- `~/.copilot/agents/`, `~/.copilot/mcp-config.json`, `~/.copilot/settings.json` — user config.
- `COPILOT_HOME` relocates the config/state root; `COPILOT_CACHE_HOME` relocates cache.

## 2. Decide new vs. resumed
- New: `session.id=<id>` with `resume=false`.
- Resumed: `loaded ~/.copilot/session-state/<id>/events.jsonl` together with `resume=true`, or a
  `--resume` / `--continue` / `/resume` invocation. A stable id reused across runs means resume.
- If the wrong id was resumed, stop and restart with the intended session id.

## 3. Read the log checklist
1. Count unique session ids; note any id reused across runs.
2. Find the resume signal (`resume=true`, `--resume`, `--continue`, `/resume`).
3. Confirm the editor link (`ide=Visual Studio Code connected` / `/ide`).
4. Confirm MCP loading (`mcp loaded ... servers=[...]`) or an intentional disable
   (`--disable-builtin-mcps`, `--disable-mcp-server`).
5. Record the tools actually used (`read`, `search`, `edit`, `execute`, `github/get_issue`).

## 4. Recover from context drift
Drift is when the session's assumptions no longer match reality. Recover in this order:
1. Re-read the files the session claims to have changed.
2. Check the current branch and commit SHA against the captured values.
3. Re-run validation: `./all.sh` here (and `python3 python/gen_vectors.py && git diff --exit-code`).
4. Reconcile with any checkpoint or PR comment left by a parallel agent.
5. If memory is stale, update instructions/memory — do not trust the stale value.

## 5. Persist the handoff durably
Write the outcome where the next human or agent will look: a PR description, issue comment, workflow
artifact (see `.github/workflows/durable-state.yml`), or job summary. Never store secrets there.

## 6. Avoid the classic traps
- Memory is not secret storage.
- Session persistence is not the same as Copilot Memory.
- Durable artifacts beat hidden session context whenever a handoff crosses a boundary.
- Resumed in-memory tool state is not restored; re-establish it explicitly.
