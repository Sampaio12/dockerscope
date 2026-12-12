# 🐳 DockerScope

**Dockerfile & docker-compose analyzer** — a pure-Python, zero-dependency linter that audits container build hygiene and security, scores it **0–100 with a letter grade**, and renders text, JSON and HTML reports. No Docker daemon required: DockerScope only *reads* files, it never builds or starts anything.

[![CI](https://github.com/Sampaio12/dockerscope/actions/workflows/ci.yml/badge.svg)](https://github.com/Sampaio12/dockerscope/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)

> 🇧🇷 Versão em português: [README-pt.md](README-pt.md)

## Why it exists

Most image vulnerabilities and "works on my machine" build failures are born in the Dockerfile: unpinned bases, containers running as root, secrets baked into layers, `curl | sh` at build time, bloated contexts without a `.dockerignore`. DockerScope catches those *before* CI does — fast, offline, and with a fix hint for every finding.

## Features

- **20 Dockerfile rules (DS001–DS021)** — pinning & digests, root user, hard-coded secrets, `curl | sh`, sudo, apt layer hygiene, `ADD` vs `COPY`, broad `COPY .`, unknown `COPY --from` stages, invalid `EXPOSE`, shell-form `CMD`, unused stages, missing `HEALTHCHECK`/`.dockerignore`, and more.
- **11 compose rules (CS000–CS010)** — `privileged: true`, Docker socket mounts, host networking, plaintext secrets, powerful capabilities, unpinned images, sensitive bind mounts.
- **Real Dockerfile parser** — line continuations, comments, case-insensitive keywords, multi-stage builds, `ENV`/`ARG` in both modern and legacy forms.
- **Built-in YAML-subset parser** for compose files — no PyYAML, no dependencies at all.
- **Score & grade** — 100 minus severity weights (critical 15, high 10, medium 5, low 2), graded A–F.
- **Three report formats** — terminal text, machine-readable JSON, and a self-contained HTML dashboard.
- **CI-ready exit codes** — `--fail-on high` fails the pipeline when a serious finding exists.
- **`.dockerignore` generator** — per-ecosystem templates (python, node, go, java, generic) that always keep secrets out of the build context.
- **26 automated tests**, all passing.

## Quick start

```bash
git clone https://github.com/Sampaio12/dockerscope.git
cd dockerscope
pip install .

dockerscope lint examples/Dockerfile.bad        # score 10/100, grade F
dockerscope lint examples/Dockerfile.good       # score 100/100, grade A
dockerscope compose examples/docker-compose.yml # score 23/100, grade F
dockerscope scan ./my-project --fail-on high    # CI gate for a whole project
dockerscope ignore --ecosystem python,node     # writes a hardened .dockerignore
```

No installation needed either — it runs straight from the source tree:

```bash
python3 -m dockerscope lint path/to/Dockerfile --format json
python3 -m dockerscope lint path/to/Dockerfile --format html -o report.html
```

## Example output

```text
DockerScope report — examples/Dockerfile.bad
Score: 10/100 (grade F)  |  critical: 2  high: 2  medium: 6  low: 5  info: 2
------------------------------------------------------------------------
🔴 [CRITICAL] DS011 Dockerfile:4 — ENV API_KEY appears to hard-code a secret value in the image.
           ↳ Use build secrets (--mount=type=secret) or runtime env injection.
🔴 [CRITICAL] DS010 Dockerfile:11 — Remote script piped directly into a shell (curl | sh).
🟠 [HIGH    ] DS001 Dockerfile:2 — Base image 'python:latest' uses the mutable 'latest' tag.
🟠 [HIGH    ] DS008 Dockerfile:2 — Final stage has no USER instruction — runs as root by default.
```

## Rule catalog (summary)

| Area | Rules | Examples |
|---|---|---|
| Reproducibility | DS001, DS002, CS005 | `latest` tags, missing digests |
| Least privilege | DS008, CS001, CS002, CS007 | root user, `privileged`, host network, `SYS_ADMIN` |
| Secret hygiene | DS011, CS006 | hard-coded `API_KEY` / `DB_PASSWORD` |
| Supply chain | DS010, DS009 | `curl \| sh`, sudo in builds |
| Layer hygiene | DS003–DS007, DS015 | apt cleanup, `ADD` vs `COPY`, `COPY .` |
| Correctness | DS013, DS016, DS017, DS020 | duplicate `CMD`, invalid ports, unknown stages |
| Operability | DS012, CS009, CS010, DS021 | healthchecks, restart policies, `.dockerignore` |

Full catalog with rationale: [docs/USAGE.md](docs/USAGE.md).

## Project structure

```text
dockerscope/
├── parser.py     # Dockerfile parser (continuations, stages, ENV forms)
├── rules.py      # DS001–DS020 rule engine
├── compose.py    # YAML-subset parser + CS000–CS010 compose rules
├── scoring.py    # 0–100 score and A–F grade
├── report.py     # text / JSON / HTML renderers
├── ignoregen.py  # .dockerignore generator
└── cli.py        # lint | compose | scan | ignore
examples/         # a bad Dockerfile, a hardened one, a risky compose file
tests/            # 26 pytest tests (parser, rules, compose, CLI, reports)
```

## Testing

```bash
pip install pytest
python3 -m pytest -q   # 26 passed
```

## Design principles

- **Read-only & defensive.** DockerScope analyzes *your own* Dockerfiles and compose files to make them safer. It never builds images, starts containers, or contacts a registry.
- **Zero dependencies.** Everything is stdlib Python ≥ 3.11 — it runs anywhere Python runs, including locked-down CI.
- **Every finding is actionable.** Each rule ships with the concrete fix, not just a warning.

## License

MIT © Marcelo Sampaio — see [LICENSE](LICENSE).
