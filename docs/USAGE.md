# DockerScope — Usage & Rule Catalog

## Commands

| Command | What it does |
|---|---|
| `dockerscope lint <Dockerfile>` | Runs DS rules against one Dockerfile |
| `dockerscope compose <file.yml>` | Runs CS rules against one compose file |
| `dockerscope scan <dir>` | Lints `Dockerfile`, any compose file, and checks for `.dockerignore` |
| `dockerscope ignore [--ecosystem a,b] [-o path]` | Generates a hardened `.dockerignore` |

Common flags: `--format text|json|html`, `-o/--output <file>`,
`--fail-on critical|high|medium|low|info` (exit 1 when a finding at or above
the severity exists — designed for CI gates).

## Scoring

Score = 100 − Σ weights, floored at 0. Weights: critical 15, high 10,
medium 5, low 2, info 0. Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F < 40.

## Dockerfile rules (DS)

| ID | Sev | Rule |
|---|---|---|
| DS001 | high | Base image unpinned or tagged `latest` |
| DS002 | low | Tag-pinned but not digest-pinned |
| DS003 | low | `apt-get install` without `--no-install-recommends` |
| DS004 | medium | apt lists not removed in the same layer |
| DS005 | medium | `apt-get update` separated from install |
| DS006 | medium | `ADD` used for plain local files |
| DS007 | medium | Broad `COPY .` of the whole context |
| DS008 | high | Final stage runs as root (no `USER`, or `USER root`) |
| DS009 | medium | `sudo` inside a build step |
| DS010 | critical | Remote script piped to a shell (`curl \| sh`) |
| DS011 | critical | Secret-looking `ENV`/`ARG` with a hard-coded value |
| DS012 | low | No `HEALTHCHECK` in the final stage |
| DS013 | low | Duplicate `CMD`/`ENTRYPOINT` in the final stage |
| DS014 | medium | Relative `WORKDIR` |
| DS015 | low | `cd` inside `RUN` instead of `WORKDIR` |
| DS016 | medium/info | Invalid or privileged `EXPOSE` port |
| DS017 | high | `COPY --from` references an unknown stage |
| DS018 | low | Shell-form `CMD`/`ENTRYPOINT` (signals don't reach the app) |
| DS019 | info | Legacy `ENV KEY value` form |
| DS020 | info | Named build stage never consumed |
| DS021 | medium | (scan) project has no `.dockerignore` |

## Compose rules (CS)

| ID | Sev | Rule |
|---|---|---|
| CS000 | high | No `services` mapping found |
| CS001 | critical | `privileged: true` |
| CS002 | high | `network_mode: host` |
| CS003 | critical/high | Docker socket mount / sensitive host path mount |
| CS004 | low | Host bind mount is read-write |
| CS005 | high | Image unpinned or `latest` |
| CS006 | critical | Secret-looking environment value in plain text |
| CS007 | high | Powerful `cap_add` (SYS_ADMIN, ALL, NET_ADMIN, SYS_PTRACE) |
| CS008 | info | Port published on all interfaces |
| CS009 | low | No restart policy |
| CS010 | info | No healthcheck |

## CI example (GitHub Actions)

```yaml
- name: DockerScope gate
  run: |
    pip install .
    dockerscope scan . --fail-on high
```

## Scope & limits

DockerScope is a static analyzer. It does not build images, scan image
layers for CVEs, or evaluate runtime behavior. The compose parser covers the
YAML subset used by typical compose files (nested maps, lists, scalars,
inline lists/maps); exotic YAML features (anchors, multi-line strings) are
out of scope by design.
