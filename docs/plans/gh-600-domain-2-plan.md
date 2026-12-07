# Agent Plan: GH-600 Domain 2 Agent Tools, Skills, and Cloud Environment Setup

## Goal
Implement GitHub-native custom agent profiles, cloud-agent setup workflow, reusable skills, and MCP
configuration for the ChillDKG normative Python reference implementation following the GH-600
Domain 2 specification.

## Scope & Autonomy Level
- **Autonomy Level:** Medium (scaffolding custom agent profiles, environment workflow, reusable
  skills, and MCP configuration).
- **Inputs:** GH-600 Domain 2 requirements ("Implement tool use and environment interaction") from the
  public study guide.
- **Outputs:**
  - Read-only reference reviewer agent (`.github/agents/dkg-reviewer.agent.md`)
  - Scoped example implementer agent (`.github/agents/dkg-implementer.agent.md`)
  - Cloud-agent environment setup workflow (`.github/workflows/copilot-setup-steps.yml`)
  - ChillDKG debugging skill (`.github/skills/chilldkg-debugging/SKILL.md`)
  - Example scaffolding skill (`.github/skills/new-example/SKILL.md`)
  - Project MCP configuration (`.github/mcp.json`)
  - Domain reference guide (`docs/GH-600-Domain-2-Tools-Environment-Guide.md`)

## Steps
1. **Branch Isolation:**
   - Create and check out branch `feat/domain-2-agent-tools-and-environment`.
2. **Custom Agent Profiles:**
   - Author `dkg-reviewer.agent.md` with least-privilege tools `[read, search]`.
   - Author `dkg-implementer.agent.md` with bounded execution tools `[read, search, edit, execute]`.
3. **Cloud-Agent Environment Setup:**
   - Author `.github/workflows/copilot-setup-steps.yml` with the required job name
     `copilot-setup-steps`.
   - Install Python 3.12, enable the `pip` cache keyed on `requirements-dev.txt`, and warm imports.
4. **Reusable Skills:**
   - Author `.github/skills/chilldkg-debugging/SKILL.md` for fast troubleshooting of lit/typecheck,
     vector regeneration, and pydoc drift.
   - Author `.github/skills/new-example/SKILL.md` to enforce the `example.py` session flow and test
     expectations.
5. **MCP Configuration:**
   - Author `.github/mcp.json` using the `mcpServers` format and standard `COPILOT_MCP_` secret naming.
6. **Validation:**
   - Verify workflow YAML parses and the setup job id is exactly `copilot-setup-steps`.
   - Verify agent/skill frontmatter carries the mandatory `description`.
   - Commit and push this repository's feature branch.

## Validation Criteria
- Agent YAML frontmatter contains the required `description` and valid tool arrays.
- Setup workflow contains job ID `copilot-setup-steps` with Python 3.12 and dependency installation.
- Working tree is clean and committed to the feature branch.
