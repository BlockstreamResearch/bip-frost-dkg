# Agent Plan: GH-600 Domain 1 Agent Architecture & SDLC Setup

## Goal
Establish GitHub-native Agent Architecture and SDLC processes for the ChillDKG normative Python
reference implementation following the GH-600 Domain 1 standard.

## Scope & Autonomy Level
- **Autonomy Level:** Medium (create configuration files, harden CI concurrency/permissions, prepare
  ruleset definitions, run local validation).
- **Inputs:** GH-600 Domain 1 requirements from the public study guide; the existing Copilot
  instructions, CI workflows, and PR template already present in this repository.
- **Outputs:** repository instructions refresh, path-specific instructions, PR template, CI
  concurrency/permission hardening, branch ruleset JSON, and an executable setup guide.

## Steps
1. **Branch Isolation:**
   - Create and switch to `feat/domain-1-agent-architecture-sdlc`.
   - Never push directly to `master`.
2. **Instruction Architecture:**
   - Refresh `.github/copilot-instructions.md`: Python 3.12 normative code protections
     (`python/chilldkg_ref/`, `vectors/`), `./all.sh` validation, draft-PR-with-risk-notes rule.
   - Author `.github/instructions/python-examples.instructions.md` targeting `python/**` with the
     `python/example.py` session flow, 2-of-3 `Alice`/`Bob`/`Peter` scenarios, and test coverage.
3. **PR Accountability Template:**
   - Author `.github/pull_request_template.md` with Summary, Risk Notes (normative BIP code,
     cryptographic/randomness assumptions, workflow changes), and Validation Evidence.
4. **CI Gating & Concurrency:**
   - Harden `.github/workflows/validate-dkg.yml` with least-privilege `contents: read` and branch
     concurrency (`cancel-in-progress: true`).
   - Keep `.github/workflows/main.yml` running tests, examples, vector regeneration, and the README
     pydoc export check.
5. **Branch Ruleset Policy:**
   - Create `docs/ruleset.json` enforcing required PR approval, last-push approval,
     non-fast-forward/deletion protection, and the `validate-chilldkg` status check.
6. **Architecture & Setup Documentation:**
   - Author `docs/GH-600-Domain-1-SDLC-Guide.md` as the durable, tracked reference: SDLC pattern,
     standard file layout, ruleset schema, and the step-by-step GitHub setup.

## Validation Criteria
- `./all.sh` succeeds locally (ruff, mypy, vector regen, tests, examples).
- Git working tree contains only relevant Domain 1 configuration files.
- `.github/workflows/validate-dkg.yml` contains valid YAML with concurrency and least-privilege
  permissions defined.
- `docs/ruleset.json` conforms to the GitHub branch ruleset schema and gates on `validate-chilldkg`.
