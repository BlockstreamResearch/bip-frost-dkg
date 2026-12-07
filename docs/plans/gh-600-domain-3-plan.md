# Agent Plan: GH-600 Domain 3 Memory, State & Execution Setup

## Goal
Implement GH-600 Domain 3 ("Manage Memory, State, and Execution") in `bip-frost-dkg` so the
repository demonstrates continuity: what an agent knows now, what persists, what can be resumed,
and how stale context is detected — with GitHub-native, auditable boundaries. The normative
protocol implementation stays untouched.

## Scope & Autonomy Level
- **Autonomy Level:** Medium (new documentation, instructions, skill, and one least-privilege
  workflow; no changes to normative code, vectors, or existing behavior).
- **Inputs:** GH-600 Domain 3 requirements from the public study guide and the Domain 1–2 pattern
  already present in this repository.
- **Outputs:**
  - `docs/GH-600-Domain-3-Memory-State-Guide.md` — domain reference guide.
  - `docs/plans/gh-600-domain-3-plan.md` — this durable plan artifact.
  - `.github/instructions/state-persistence.instructions.md` — path-scoped state/persistence rules.
  - `.github/workflows/durable-state.yml` — cross-job handoff artifact + job summary (least privilege).
  - `.github/skills/session-state-recovery/SKILL.md` — reusable session/log recovery playbook.
  - `docs/examples/sdk-session-persistence.md` — TypeScript/Python resume examples.

## Boundaries
- **Touched:** the files above; `.github/instructions/`, `.github/skills/`, `.github/workflows/`,
  `docs/`, `README.md`.
- **Forbidden:** `python/chilldkg_ref/` (normative code), `vectors/` (normative fixtures),
  existing public behavior, `.github/copilot-instructions.md` (Domain 1 contract), credentials,
  keystores, and gitignored scratch files (`*.scp`).
- **No new runtime dependency:** the durable handoff is expressed as repository artifacts and
  documentation, not as library code.

## Steps
1. **Branch Isolation:** create `feat/domain-3-memory-state-and-execution` from `origin/master`.
2. **Path-Scoped Instructions:** add `state-persistence.instructions.md` targeting
   `{python/**,.github/workflows/**,docs/**}`.
3. **Durable Handoff Workflow:** add `durable-state.yml` that computes a `branch@commit` snapshot,
   uploads an artifact, and writes a job summary so downstream jobs/agents resume from an artifact
   instead of chat memory.
4. **Session Recovery Skill:** add `session-state-recovery/SKILL.md` covering the `~/.copilot/`
   layout, `events.jsonl`, resume detection, and context-drift recovery.
5. **Guide + SDK Examples:** author the Domain 3 guide and the TS/Python resume examples.
6. **README:** mark Domain 3 implemented with links and tick the roadmap item.
7. **Validation:** `./all.sh`; validate workflow YAML and JSON.
8. **Publish:** open a PR using `.github/pull_request_template.md`.

## Validation Criteria
- `./all.sh` succeeds; `python/chilldkg_ref/` and `vectors/` are unmodified (`git diff --exit-code`).
- Workflow YAML parses and uses least-privilege `permissions: contents: read` and
  `cancel-in-progress: true`.
- Working tree contains only Domain 3 artifacts; no secrets or `*.scp` files are staged.
