---
name: chilldkg-debugging
description: Diagnoses ChillDKG test, vector-regeneration, lint, and type-check failures.
---
1. Run `python3 python/tests.sh` to isolate the failing layer (ruff, mypy, vectors, tests).
2. If vectors are stale, regenerate with `python3 python/gen_vectors.py` and diff `vectors/`.
3. Never hand-edit `python/chilldkg_ref/` or `vectors/` — they are normative; escalate instead.
4. If the README pydoc block drifts, run `./update-pydoc.sh` and re-check `git diff`.
