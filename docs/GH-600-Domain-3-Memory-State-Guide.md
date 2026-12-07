# GH-600 Domain 3: Manage Memory, State & Execution Guide

> **Target Profile:** `defconradio`
> **Standard:** GH-600: Developing in Agentic AI Systems — Domain 3 (Manage Memory, State, and Execution)
> **Applicable Repositories:**
> - `defconradio/bip-frost-dkg` (this repo — Python 3.12 Normative Cryptographic Reference)
> - `defconradio/defconradio.github.io` (static site, JavaScript)
> - `defconradio/KMP-scaffold` (Kotlin Multiplatform Clean Architecture / MVVM scaffold)
> - `defconradio/apagar-org` (Production Kotlin Multiplatform Organization Scaffold)
> **Reference:** [GH-600 Public Study Guide §4](https://gist.github.com/defconradio/e4941d7577cbd1e2a1b0ccf346515f74#4-domain-3-manage-memory-state-and-execution)

---

## 1. Core Philosophy: Continuity Without Hidden State

Domain 3 is about continuity: **what the agent knows now, what persists, what can be resumed, and how
stale context is detected**. The fail-safe default is to keep state in *durable, auditable* GitHub
artifacts rather than in hidden session context, and to **re-verify before acting** on anything
remembered.

Three rules drive every decision in this domain:

| Rule | Meaning |
|---|---|
| Memory is not secret storage | Never put credentials, tokens, or PII into memory or state. |
| Session persistence ≠ Copilot Memory | Resumable execution and reusable facts/preferences are different stores. |
| Verify before you trust | Stale memory must be checked against the current branch/ref. |

---

## 2. Memory Types

| Type | Use | Lifetime |
|---|---|---|
| Short-term context | Current prompt / turn | Ephemeral |
| Copilot Memory | Reusable repository facts and user preferences | Long-lived |
| Session state | Resumable agent execution | Until deleted |
| External durable state | PRs, issues, artifacts, logs, files, databases | Auditable, indefinite |

Choose the **durable** store whenever state must be auditable or handed to a human or another agent:

- PR description
- Issue comment
- Workflow artifact
- Session log
- Commit
- Check run
- Audit log

> Do not store secrets in memory, prompts, instructions, or comments.

---

## 3. Copilot Memory

Copilot Memory stores repository-level facts and user-level preferences.

- **Repository facts** are scoped to the repository (conventions, build commands, layouts).
- **User preferences** are scoped to the user and differ from repository facts.
- Repository facts should be **validated against the current branch** before use.
- **Stale memory can cause wrong conventions** — an outdated fact silently produces the wrong code.

---

## 4. Copilot CLI Logs & Session State

Default root: `~/.copilot/`. Key paths:

| Path | Meaning |
|---|---|
| `~/.copilot/agents/` | user custom agents |
| `~/.copilot/config.json` | account / auth metadata |
| `~/.copilot/ide/` | IDE connection state |
| `~/.copilot/logs/` | process logs |
| `~/.copilot/logs/process-{timestamp}-{pid}.log` | one process log |
| `~/.copilot/mcp-config.json` | user MCP config |
| `~/.copilot/session-state/` | per-session state |
| `~/.copilot/session-state/<id>/events.jsonl` | session events |
| `~/.copilot/session-store.db` | indexed session database |
| `~/.copilot/settings.json` | user settings |

Environment overrides: `COPILOT_HOME` changes the config/state root; `COPILOT_CACHE_HOME` changes the
cache location.

### Reading CLI logs (checklist)

1. Count unique session IDs.
2. Check whether the same session ID is reused (a reused ID implies resume).
3. Look for `--resume`, `--continue`, `/resume`, or `resume=true`.
4. Look for `session-state/<id>/events.jsonl`.
5. Look for `Visual Studio Code connected` or `/ide`.
6. Look for MCP config load lines.
7. Look for disabling flags: `--disable-builtin-mcps`, `--disable-mcp-server`.
8. Look for tool calls: `read`, `search`, `edit`, `execute`, `jira/get_issue`.

**Mock log**

```text
2026-05-24T08:31:03Z session.id=run-101 cwd=/work/repo
2026-05-24T08:31:04Z ide=Visual Studio Code connected
2026-05-24T08:31:05Z mcp loaded ~/.copilot/mcp-config.json servers=[github,jira]
2026-05-24T08:31:15Z tool=search args="refund"
2026-05-24T08:31:20Z tool=jira/get_issue args="PAY-144"
```

Interpretation: one session (`run-101`), editor connected, MCP enabled with GitHub and Jira, and the
agent used repository search plus an MCP tool.

**Mock resume**

```text
session.id=run-101 resume=true
loaded ~/.copilot/session-state/run-101/events.jsonl
```

Interpretation: an existing session was resumed.

---

## 5. SDK Session Persistence

A stable `sessionId` enables resume; see
[`docs/examples/sdk-session-persistence.md`](examples/sdk-session-persistence.md) for TypeScript and
Python snippets. Remember:

- A stable `sessionId` enables resume.
- Provider / API keys are **not** persisted.
- In-memory tool state is **not** persisted.
- `disconnect()` keeps session data.
- `deleteSession()` permanently deletes session data.

---

## 6. Context Drift

Drift happens when the agent's assumptions diverge from reality.

**Causes:** stale memory · old instructions · repository changed after task start · multiple agents
editing the same files · a missing handoff artifact · the wrong session resumed.

**Fixes:** re-read files · check the current branch/ref · store handoff notes in a PR/artifact ·
update instructions or memory · re-run tests/scans · use branch isolation and concurrency control.

The drift check has both a code form and a repo form. In `apagar-org` it is the
`DetectContextDriftUseCase` pattern (captured `SessionState` + current branch/commit/memory
revision → `DriftReport`); in this repository the equivalent is procedural: before acting on
remembered state, re-run `./all.sh`, regenerate vectors with `python3 python/gen_vectors.py`, and
diff against `origin/master` — CI already enforces the same check with
`git diff --exit-code` in both workflows.

---

## 7. Scenario Patterns

**New session**

```text
session.id=abc123
resume=false
```

**Resumed session**

```text
session.id=abc123
loaded ~/.copilot/session-state/abc123/events.jsonl
resume=true
```

**IDE attached**

```text
ide=Visual Studio Code connected
```

**MCP enabled / disabled**

```text
mcp loaded ~/.copilot/mcp-config.json servers=[github,jira]
argv=["copilot","--disable-builtin-mcps","-p","review"]
```

---

## 8. State Storage Choices

| Need | Store in |
|---|---|
| Continue same SDK/CLI session | session ID / session-state |
| Share a plan between workflow jobs | artifact or job output |
| Preserve a review decision | PR comment / review |
| Preserve a long-term repo convention | instructions or repository memory |
| Preserve an audit trail | PR / session / workflow / audit logs |

**Domain 3 traps**

- Memory is not secret storage.
- Session persistence is not the same as Copilot Memory.
- PR comments/artifacts are better than hidden session context when humans or other agents need the handoff.
- Stale memory should be verified against the current branch.

---

## 9. Repository Implementation Map

```text
bip-frost-dkg/
├── .github/
│   ├── instructions/
│   │   ├── python-examples.instructions.md        # Path rules for python/** examples
│   │   └── state-persistence.instructions.md      # State/memory rules for persistence code & workflows
│   ├── skills/
│   │   └── session-state-recovery/
│   │       └── SKILL.md                           # Recover/resume/validate sessions & logs
│   └── workflows/
│       └── durable-state.yml                      # Cross-job handoff artifact + job summary
└── docs/
    ├── examples/
    │   └── sdk-session-persistence.md             # TS/Python resume snippets
    ├── plans/
    │   └── gh-600-domain-3-plan.md                # Durable plan artifact
    └── GH-600-Domain-3-Memory-State-Guide.md      # This guide
```

---

## 10. Validation

```bash
# Lint, typecheck, vectors, tests, examples, and README pydoc export
./all.sh

# Workflow YAML / JSON sanity (optional, if tools are available)
python3 -c "import yaml,sys; yaml.safe_load(open('.github/workflows/durable-state.yml'))"
```
