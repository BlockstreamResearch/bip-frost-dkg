# GH-600 Domain 2: Tool Use & Environment Interaction Guide

> **Target Profile:** `defconradio`
> **Standard:** GH-600: Developing in Agentic AI Systems — Domain 2 (Implement Tool Use and Environment Interaction)
> **Applicable Repositories:**
> - `defconradio/bip-frost-dkg` (this repo — Python 3.12 Normative Cryptographic Reference)
> - `defconradio/defconradio.github.io` (static site, JavaScript)
> - `defconradio/KMP-scaffold` (Kotlin Multiplatform Clean Architecture / MVVM scaffold)
> - `defconradio/apagar-org` (Production Kotlin Multiplatform Organization Scaffold)
> **Reference:** [GH-600 Public Study Guide §3](https://gist.github.com/defconradio/e4941d7577cbd1e2a1b0ccf346515f74#3-domain-2-implement-tool-use-and-environment-interaction)

---

## 1. Core Principles: Least-Privilege Tools & Environment Parity

Domain 2 is the largest technical area: how autonomous agents interact with repositories, external
data sources, the command line, and ephemeral cloud environments. Four principles drive everything:

| Principle | Meaning |
|---|---|
| Least-privilege specialization | Split agent roles into narrow profiles instead of one all-powerful agent. |
| Environment determinism | Cloud agents run in ephemeral Linux VMs with no cache; toolchains must be warmed. |
| Durable skills | Recurring diagnostics and scaffolding become versioned, reviewable repo assets. |
| Secure MCP | Connect external systems with least-privilege tool exposure and `COPILOT_MCP_` hygiene. |

---

## 2. Copilot Customization File Inventory

Know these paths cold — most Domain 2 questions resolve to "which file holds this?"

| File or directory | Purpose |
|---|---|
| `.github/copilot-instructions.md` | Repository-wide instructions |
| `.github/instructions/*.instructions.md` | Path-specific instructions (`applyTo` glob) |
| `AGENTS.md` | Agent-oriented instructions; the nearest file can take precedence |
| `.github/agents/*.md` or `.github/agents/*.agent.md` | Custom agent profiles |
| `.github/skills/<skill-name>/SKILL.md` | Agent skills (auto-loaded, cross-surface; prompt files still exist but are IDE-only) |
| `.github/hooks/*.json` | CLI / cloud-agent hooks |
| `.github/workflows/copilot-setup-steps.yml` | Cloud-agent environment setup |
| `.mcp.json`, `.github/mcp.json`, `.vscode/mcp.json` | MCP config, depending on surface |

**Path-specific instructions**

```markdown
---
applyTo: "src/payments/**"
---

Payment changes must include tests for refunds, retries, and idempotency.
```

---

## 3. Custom Agent YAML (`.github/agents/*.agent.md`)

Custom agent profiles live under `.github/agents/` (organization/enterprise agents may live under
`/agents/` in a `.github-private` repository).

### Frontmatter keys

| Key | Meaning |
|---|---|
| `description` | **Required** purpose/capability description |
| `name` | Optional display name (defaults to filename) |
| `tools` | Tool list available to the agent |
| `mcp-servers` | MCP config in YAML form |
| `target` | Surface such as `github-copilot` or `vscode` |
| `model` | Model choice where supported |
| `disable-model-invocation` | Prevent inferred invocation |
| `user-invocable` | Whether users can invoke directly |
| `metadata` | Extra metadata |

### Traps

- `description` is **required**; `name` is **not** the required field.
- If `tools` is **omitted**, all available tools may be enabled.
- `tools: []` **disables** all tools.
- `tools: ["*"]` is usually too broad unless the scenario explicitly says trusted or sandboxed.
- `handoffs` may appear in other formats but is **ignored** by the Copilot cloud agent.

---

## 4. Tool Meanings & Least Privilege

| Tool | Meaning | Use when |
|---|---|---|
| `read` | Read file contents | Agent must inspect files |
| `search` | **Repository** file/text search | Agent must find code/files |
| `edit` | Edit/write files | Agent must modify files |
| `execute` | Run shell commands | Agent must run tests/scripts |
| `agent` | Invoke another custom agent | Agent coordinates subagents |
| `web` | Fetch URLs / web search | Not applicable for cloud agent today |
| `todo` | Task list | Not supported in cloud agent today |

Least-privilege choices:

```yaml
# Inspect but do not edit
tools:
  - read
  - search
```

```yaml
# Modify files and run tests
tools:
  - read
  - search
  - edit
  - execute
```

```yaml
# Orchestrate another specialist
tools:
  - read
  - search
  - agent
```

What to notice:

- `search` is **repository** search, not internet search; `web` is **not** a replacement for it.
- Add `edit` only when changes are required; omit it for pure review.
- Add `execute` only when shell execution is required.
- Add `agent` when invoking another custom agent.

### Agent-to-agent invocation

Custom-agent tool aliases for invoking another custom agent: `agent`, `custom-agent`, `Task`.

```markdown
---
name: orchestrator
description: Coordinates review, audit, and consolidation.
tools:
  - read
  - search
  - agent
---

Use the reviewer agent for code review.
Use the auditor agent for compliance and traceability.
Then consolidate both outputs into one recommendation.
```

---

## 5. Concrete Agent Profiles (this repository)

Both profiles below are the ones shipped in this repository.

**A. Read-only reference reviewer — [`.github/agents/dkg-reviewer.agent.md`](../.github/agents/dkg-reviewer.agent.md)**

```markdown
---
name: dkg-reviewer
description: Reviews ChillDKG examples, tests, and docs against the normative reference without modifying code.
tools:
  - read
  - search
---
Inspect changes in `python/`, `vectors/`, and `docs/`.
Verify that `python/chilldkg_ref/` and `vectors/` stay untouched unless the task explicitly
targets them, and that new examples follow the `python/example.py` session flow.
Do not edit files or execute shell commands. Report findings by file path and line number.
```

**B. Scoped example implementer — [`.github/agents/dkg-implementer.agent.md`](../.github/agents/dkg-implementer.agent.md)**

```markdown
---
name: dkg-implementer
description: Implements ChillDKG examples and unit tests in Python and runs the validation suite.
tools:
  - read
  - search
  - edit
  - execute
---
Follow `.github/copilot-instructions.md` and `.github/instructions/python-examples.instructions.md`.
Implement changes on a feature branch and verify using `./all.sh`.
```

The split is deliberate: the reviewer is read-only (`read`, `search`), and the implementer adds
`edit` and `execute` only because it must change files and run the validation suite.

---

## 6. MCP Configuration

MCP exposes external tools and data sources to agents.

### The key naming distinction

| Surface | Key |
|---|---|
| Custom agent YAML | `mcp-servers` (kebab-case) |
| MCP JSON config | `mcpServers` (camelCase) |

### Transport types

Choose the MCP `type` from the **shape** of the server configuration:

| Server shape | `type` | Required fields | Meaning |
|---|---|---|---|
| local process | `local` or `stdio` | `command`, `args` | starts a subprocess over stdin/stdout |
| remote Streamable HTTP | `http` | `url` | connects to a remote MCP endpoint over HTTP |
| remote Server-Sent Events | `sse` | `url` | legacy SSE transport, still supported |

Decision rule:

- Top-level `command` + `args` → local process transport (`local` / `stdio`).
- Top-level `url` → remote transport (`http`, or `sse` if the endpoint says SSE).
- Top-level `url` with no `http` option available → choose `sse` over `local`/`stdio`.
- A `url` **inside `args`** with `command: npx` is still a **local bridge** → `local` / `stdio`.

### MCP inside a custom agent

```markdown
---
name: jira-triage
description: Reads Jira issue context and proposes repository changes.
tools:
  - read
  - search
  - jira/get_issue
mcp-servers:
  jira:
    type: local
    command: npx
    args:
      - -y
      - jira-mcp
    tools:
      - get_issue
    env:
      JIRA_TOKEN: ${{ secrets.COPILOT_MCP_JIRA_TOKEN }}
---

Use Jira only for issue context. Never print secrets.
```

### Project MCP JSON — [`.github/mcp.json`](../.github/mcp.json)

```json
{
  "mcpServers": {
    "github": {
      "type": "local",
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "tools": ["*"],
      "env": {
        "GITHUB_PERSONAL_ACCESS_TOKEN": "$COPILOT_MCP_GITHUB_TOKEN"
      }
    }
  }
}
```

### Remote MCP and tool naming

```json
{
  "mcpServers": {
    "context7": {
      "type": "http",
      "url": "https://mcp.context7.com/mcp",
      "headers": { "CONTEXT7_API_KEY": "$COPILOT_MCP_CONTEXT7_API_KEY" },
      "tools": ["*"]
    }
  }
}
```

```yaml
tools:
  - jira/get_issue   # one tool from a server
  - github/*         # all tools from a server
```

- Copilot cloud-agent MCP secret/variable names must start with `COPILOT_MCP_`.
- Cloud agent does not currently support remote MCP servers that rely on OAuth authorization.
- GitHub MCP server is read-only by default and scoped to the source repository.
- `headers` = remote HTTP/SSE auth; `env` = environment variables for a local process.
- Adapting `.vscode/mcp.json`: add `tools`, replace `inputs`/`envFile` with `env`, store credentials
  as Agents secrets/variables.

### MCP governance

- The MCP registry URL controls the approved registry; **Registry only** is stricter than **Allow all**.
- Enterprise policy can override organization policy.
- MCP allowlist ≠ firewall allowlist: firewall governs **network egress**, MCP allowlist governs
  **MCP server usage**.

---

## 7. Copilot CLI Basics

| Command/flag | Meaning |
|---|---|
| `copilot` | Start interactive CLI |
| `copilot login` | Authenticate |
| `copilot init` | Generate/update repository instructions |
| `copilot -p "..."` | Programmatic (non-interactive) prompt |
| `--agent=NAME` | Use a custom agent |
| `--allow-tool` / `--deny-tool` | Allow / deny tool patterns |
| `--available-tools` | Limit visible tools |
| `--no-ask-user` | Prevent interactive questions (avoid CI hangs) |
| `--autopilot` | Local autonomous continuation |
| `--resume` / `--continue` | Resume named / continue latest session |
| `--output-format=json` | Machine-readable output |

Slash commands: `/plan`, `/review`, `/pr`, `/mcp`, `/agent`, `/session`, `/ide`, `/delegate`, `/fleet`.

### CI example — non-interactive automation

```yaml
name: Copilot report

on:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  report:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
      - run: npm install -g @github/copilot
      - name: Run Copilot CLI
        env:
          COPILOT_GITHUB_TOKEN: ${{ secrets.PERSONAL_ACCESS_TOKEN }}
        run: |
          copilot -p "Summarize the current branch in summary.md" \
            --allow-tool='read,search,edit,shell(git:*)' \
            --no-ask-user
          cat summary.md >> "$GITHUB_STEP_SUMMARY"
```

### `/delegate`, `--autopilot`, and `/fleet`

| Feature | Where work happens | Purpose |
|---|---|---|
| `--autopilot` | local CLI/runner | continue locally |
| `/delegate` or `& prompt` | Copilot cloud agent | background cloud task/PR |
| `/fleet` | CLI orchestration | split into parallel subagents |

---

## 8. Cloud-Agent Environment Setup

File: [`.github/workflows/copilot-setup-steps.yml`](../.github/workflows/copilot-setup-steps.yml)

```yaml
name: Copilot Setup Steps

on:
  workflow_dispatch:

jobs:
  copilot-setup-steps:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"
          cache: "pip"
          cache-dependency-path: "requirements-dev.txt"

      - name: Install dependencies
        run: pip install -r requirements-dev.txt
```

Remember:

- The job **must** be named `copilot-setup-steps`.
- The file **must** exist on the default branch to run for cloud tasks.
- Setup steps **prepare** the cloud-agent environment; they are **not** the same as a workflow that runs
  `copilot -p`.
- If setup fails, remaining steps are skipped and Copilot starts with the current environment.

---

## 9. Reusable Skills

**A. Diagnostic skill — [`.github/skills/chilldkg-debugging/SKILL.md`](../.github/skills/chilldkg-debugging/SKILL.md)**

```markdown
---
name: chilldkg-debugging
description: Diagnoses ChillDKG test, vector-regeneration, lint, and type-check failures.
---
1. Run `python3 python/tests.sh` to isolate the failing layer (ruff, mypy, vectors, tests).
2. If vectors are stale, regenerate with `python3 python/gen_vectors.py` and diff `vectors/`.
3. Never hand-edit `python/chilldkg_ref/` or `vectors/` — they are normative; escalate instead.
```

**B. Example scaffolding skill — [`.github/skills/new-example/SKILL.md`](../.github/skills/new-example/SKILL.md)**

```markdown
---
name: new-example
description: Scaffolds a new ChillDKG example in python/examples with matching unit tests.
---
Create a new example for the specified scenario:
1. Model the session flow after `python/example.py`
   (`hostpubkey_gen` → `participant_step1` → `coordinator_step1` → `participant_step2`
   → `coordinator_finalize` → `participant_finalize`).
2. Use realistic participant names (`Alice`, `Bob`, `Peter`) for 2-of-3 threshold scenarios
   (`t = 2, n = 3`).
3. Keep `python/chilldkg_ref/` and `vectors/` untouched.
4. Add unit tests in `python/tests/` covering success, recovery, and faulty-party blame.
5. Run `./all.sh` to verify (ruff, mypy, vectors, tests, examples).
```

---

## 10. Complete Domain 2 File Layout

```text
bip-frost-dkg/
├── .github/
│   ├── agents/
│   │   ├── dkg-reviewer.agent.md                 # Read-only reviewer [read, search]
│   │   └── dkg-implementer.agent.md              # Bounded implementer [read, search, edit, execute]
│   ├── workflows/
│   │   ├── main.yml                              # Tests, examples, vectors, pydoc check [Domain 1]
│   │   ├── validate-dkg.yml                      # Concurrency-controlled CI gate [Domain 1]
│   │   └── copilot-setup-steps.yml               # Cloud-agent environment setup [Domain 2]
│   ├── skills/
│   │   ├── chilldkg-debugging/SKILL.md           # Reusable diagnostic skill [Domain 2]
│   │   └── new-example/SKILL.md                  # Example scaffolding skill [Domain 2]
│   ├── instructions/
│   │   └── python-examples.instructions.md       # Path rules for python/** [Domain 1]
│   ├── mcp.json                                  # Project MCP configuration [Domain 2]
│   ├── copilot-instructions.md                   # Repo-wide guardrails [Domain 1]
│   └── pull_request_template.md                  # PR gate template [Domain 1]
├── .vscode/
│   └── mcp.json                                  # Local editor MCP configuration
└── docs/
    ├── GH-600-Domain-1-SDLC-Guide.md             # Domain 1 reference guide
    ├── GH-600-Domain-2-Tools-Environment-Guide.md  # This guide
    ├── GH-600-Domain-3-Memory-State-Guide.md     # Domain 3 reference guide
    └── plans/gh-600-domain-2-plan.md             # Durable Domain 2 plan artifact
```

---

## 11. Domain 2 Self-Check & Traps

**Self-check**

1. What is the required field in custom-agent YAML? → `description`.
2. What does `search` mean? → repository/file search, **not** web.
3. Which tool allows sub-agent invocation? → `agent`.
4. Where does `mcp-servers` go? → inside custom-agent YAML frontmatter.
5. Difference between `mcp-servers` and `mcpServers`? → YAML frontmatter (kebab) vs JSON config (camel).
6. What file configures cloud-agent setup? → `.github/workflows/copilot-setup-steps.yml`.
7. Why use `--no-ask-user` in CI? → prevent interactive hangs.
8. Difference between `/delegate` and `/fleet`? → `/delegate` hands off to cloud agent; `/fleet` splits
   into parallel subagents locally.

**Tool traps:** `search` is repo-only · `web` ≠ `search` · `agent` needed for subagent calls ·
omit `edit` for review · omit `execute` when no shell needed · avoid `tools: ["*"]` unless trusted.

**MCP traps:** `mcp-servers` (YAML) vs `mcpServers` (JSON) · `server/tool` = one tool, `server/*` = all ·
Agents secrets ≠ Actions secrets · MCP allowlist ≠ firewall allowlist.

**CLI traps:** `copilot -p` is noninteractive · `--no-ask-user` matters in CI · `/delegate` → cloud,
`/fleet` → subagents, `--autopilot` → local.

**Cloud setup traps:** job name must be `copilot-setup-steps` · must be on the default branch · setup
prepares the environment, it is not the `copilot -p` automation.

---

## 12. How to Send Up Domain 2 to GitHub

```bash
# Branch isolation (never push to master)
git checkout -b feat/domain-2-agent-tools-and-environment

# Stage the domain 2 artifacts
git add .github/ docs/ .vscode/
git commit -m "chore: scaffold GH-600 domain 2 agent tools, skills, and cloud environment"

# Push and open a PR against master
git push -u origin feat/domain-2-agent-tools-and-environment
```

Open a PR against `master` using [`.github/pull_request_template.md`](../.github/pull_request_template.md),
then fill in Risk Notes and Validation Evidence.
