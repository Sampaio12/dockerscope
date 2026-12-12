# Contributing to DockerScope

Thanks for your interest! Contributions are welcome.

## Development setup

```bash
git clone https://github.com/Sampaio12/dockerscope.git
cd dockerscope
pip install pytest
python3 -m pytest -q
```

No runtime dependencies — keep it that way. Everything must work on the
Python ≥ 3.11 standard library alone.

## Adding a rule

1. Write the rule function in `dockerscope/rules.py` (Dockerfile) or
   `dockerscope/compose.py` (compose): signature `(doc) -> list[Finding]`.
2. Give it the next free ID (`DS0xx` / `CS0xx`), a severity, a clear message
   and an actionable `hint`.
3. Register it in `ALL_RULES` (Dockerfile rules) and document it in
   `docs/USAGE.md` and the README summary table.
4. Add tests: the bad example should trigger it, the good example must not
   trigger anything serious.

## Pull requests

- Keep the zero-dependency rule.
- All tests must pass (`python3 -m pytest -q`).
- Describe the problem the change solves, not just what changed.
