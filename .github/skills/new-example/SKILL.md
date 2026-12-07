---
name: new-example
description: Scaffolds a new ChillDKG example in python/examples with matching unit tests.
---
Create a new example for the specified scenario:
1. Model the session flow after `python/example.py` (`hostpubkey_gen` -> `participant_step1` ->
   `coordinator_step1` -> `participant_step2` -> `coordinator_finalize` -> `participant_finalize`).
2. Use realistic participant names (`Alice`, `Bob`, `Peter`) for 2-of-3 threshold scenarios
   (`t = 2, n = 3`).
3. Keep `python/chilldkg_ref/` and `vectors/` untouched.
4. Add unit tests in `python/tests/` covering success, recovery, and faulty-party blame.
5. Run `./all.sh` to verify (ruff, mypy, vectors, tests, examples).
