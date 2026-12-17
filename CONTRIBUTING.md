# Contributing

Issues and pull requests are welcome. If you find a bug in one of the tools, a false positive in a detection rule, or a mistake in a write-up, open an issue with enough detail to reproduce it.

For code changes:

- Keep everything standard library. The tools are meant to run on a box you just got shell on, with no pip.
- Add or update a test in `tests/`. The suite is plain `unittest`: `python3 -m unittest discover -s tests -v`.
- Generated files (`evidence/`, `sample_events.jsonl`, `challenge.bin`, `dns.log`, `crackme.py`) are produced by the `make_*` / `generate_*` scripts next to them. Change the script, rerun it, commit both.

If you want to report a security issue in this repository itself, see `advisories/DISCLOSURE_POLICY.md`.
