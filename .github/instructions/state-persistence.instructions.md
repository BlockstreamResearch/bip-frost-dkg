---
applyTo: "{python/**,.github/workflows/**,docs/**}"
---
# Session State & Memory Persistence Guidelines (GH-600 Domain 3)

- **Never store secrets in memory or state:** no tokens, keys, passwords, or PII in session state,
  checkpoints, prompts, instructions, workflow artifacts, or comments. Memory is not secret storage.
- **Separate memory kinds:** short-term context (current prompt), Copilot Memory (reusable facts and
  preferences), session state (resumable execution), and external durable state (PRs, issues,
  artifacts, logs, databases) are distinct. Do not use one to do another's job.
- **Repository facts are branch-scoped:** always verify remembered conventions against the current
  branch/ref; stale memory can silently encode the wrong convention.
- **Resume needs a stable `sessionId`:** persistence is keyed by session id. Do not generate a new id
  for a resumed run, or the previous state becomes unreachable.
- **DKG ceremonies are state machines:** a ChillDKG session moves through `participant_step1` ->
  `coordinator_step1` -> `participant_step2` -> `coordinator_finalize` -> `participant_finalize`.
  Record and resume a ceremony from an explicit snapshot, never by replaying a partial transcript.
- **Prefer durable, auditable handoffs:** when humans or other agents need continuity, put the handoff
  in a PR description, issue comment, workflow artifact, or job summary — not in hidden session context.
- **Normative code is out of scope:** `python/chilldkg_ref/` and `vectors/` define protocol state;
  do not edit them from persistence work. Regenerate vectors with `python3 python/gen_vectors.py`.
- **Testing:** any new state or persistence logic ships with deterministic tests in `python/tests/`
  (no wall-clock or network dependence) and must pass `./all.sh`.
