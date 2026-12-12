"""Dockerfile lint rules (DS001-DS020).

Every rule is defensive/best-practice oriented: pinning, least privilege,
secret hygiene, layer hygiene and reproducibility. A rule is a function
(DockerfileDoc) -> list[Finding].
"""
from __future__ import annotations

import re

from .models import DockerfileDoc, Finding
from .parser import parse_env_pairs, split_copy_args

SECRET_KEY_RE = re.compile(
    r"(PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|AWS_ACCESS)", re.IGNORECASE
)
PIPE_TO_SHELL_RE = re.compile(r"(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba)?sh\b")


def _f(rule_id, severity, message, line=None, hint=""):
    return Finding(rule_id=rule_id, severity=severity, message=message, line=line, hint=hint)


def rule_unpinned_base(doc: DockerfileDoc) -> list[Finding]:
    out = []
    for st in doc.stages:
        if st.base_image.lower() == "scratch":
            continue
        if st.digest is None and st.tag is None:
            out.append(_f("DS001", "high",
                          f"Base image '{st.base_image}' has no tag or digest — builds are not reproducible.",
                          st.line, "Pin an exact tag (python:3.12.4-slim) or a digest."))
        elif st.tag == "latest":
            out.append(_f("DS001", "high",
                          f"Base image '{st.base_image}' uses the mutable 'latest' tag.",
                          st.line, "Pin an exact version tag or digest."))
    return out


def rule_no_digest(doc: DockerfileDoc) -> list[Finding]:
    return [
        _f("DS002", "low",
           f"Base image '{st.base_image}' is tag-pinned but not digest-pinned; the tag can be re-pushed.",
           st.line, "For maximum reproducibility pin image@sha256:<digest>.")
        for st in doc.stages
        if st.digest is None and st.tag not in (None, "latest") and st.base_image.lower() != "scratch"
    ]


def rule_apt_hygiene(doc: DockerfileDoc) -> list[Finding]:
    out = []
    for ins in doc.by_keyword("RUN"):
        cmd = ins.args
        if "apt-get install" in cmd or "apt install" in cmd:
            if "--no-install-recommends" not in cmd:
                out.append(_f("DS003", "low",
                              "apt-get install without --no-install-recommends installs extra packages.",
                              ins.line, "Add --no-install-recommends."))
            if "rm -rf /var/lib/apt/lists" not in cmd:
                out.append(_f("DS004", "medium",
                              "apt package lists are not removed in the same layer — image bloat and stale metadata.",
                              ins.line, "Append '&& rm -rf /var/lib/apt/lists/*' to the same RUN."))
        if "apt-get update" in cmd and "install" not in cmd:
            out.append(_f("DS005", "medium",
                          "apt-get update in a separate layer from install can cache stale package indexes.",
                          ins.line, "Combine update && install in one RUN."))
    return out


def rule_add_vs_copy(doc: DockerfileDoc) -> list[Finding]:
    out = []
    for ins in doc.by_keyword("ADD"):
        _, sources, _ = split_copy_args(ins.args)
        remote = any(s.startswith(("http://", "https://")) for s in sources)
        archive = any(s.endswith((".tar", ".tar.gz", ".tgz", ".tar.xz", ".tar.bz2")) for s in sources)
        if not remote and not archive:
            out.append(_f("DS006", "medium",
                          "ADD used for local files — COPY is clearer and does not silently extract or fetch.",
                          ins.line, "Use COPY for local files and directories."))
    return out


def rule_broad_copy(doc: DockerfileDoc) -> list[Finding]:
    out = []
    for ins in doc.by_keyword("COPY"):
        _, sources, dest = split_copy_args(ins.args)
        if sources and sources[0] in (".", "./") and dest in (".", "./", "/app", "/app/"):
            out.append(_f("DS007", "medium",
                          "COPY . copies the whole build context — secrets and junk can leak into the image.",
                          ins.line, "Copy only what you need and maintain a .dockerignore."))
    return out


def rule_root_user(doc: DockerfileDoc) -> list[Finding]:
    out = []
    final = doc.final_stage_instructions()
    users = [i for i in final if i.keyword == "USER"]
    if doc.stages and not users:
        out.append(_f("DS008", "high",
                      "Final stage has no USER instruction — the container runs as root by default.",
                      doc.stages[-1].line, "Create a non-root user and add 'USER <name>'."))
    for u in users:
        if u.args.strip().split(":")[0] in ("root", "0"):
            out.append(_f("DS008", "high", "Final stage sets USER root explicitly.", u.line,
                          "Run as a dedicated non-root user."))
    return out


def rule_sudo_and_pipes(doc: DockerfileDoc) -> list[Finding]:
    out = []
    for ins in doc.by_keyword("RUN"):
        if re.search(r"\bsudo\b", ins.args):
            out.append(_f("DS009", "medium", "sudo used inside a build — build steps already run as root.",
                          ins.line, "Remove sudo; it only adds attack surface."))
        if PIPE_TO_SHELL_RE.search(ins.args):
            out.append(_f("DS010", "critical",
                          "Remote script piped directly into a shell (curl | sh) — unaudited code execution at build time.",
                          ins.line, "Download, verify a checksum/signature, then run."))
    return out


def rule_secrets_in_env(doc: DockerfileDoc) -> list[Finding]:
    out = []
    for kw in ("ENV", "ARG"):
        for ins in doc.by_keyword(kw):
            for key, value in parse_env_pairs(ins.args):
                if SECRET_KEY_RE.search(key) and value and "$" not in value:
                    out.append(_f("DS011", "critical",
                                  f"{kw} {key} appears to hard-code a secret value in the image.",
                                  ins.line, "Use build secrets (--mount=type=secret) or runtime env injection."))
    return out


def rule_healthcheck(doc: DockerfileDoc) -> list[Finding]:
    final = doc.final_stage_instructions()
    if doc.stages and not any(i.keyword == "HEALTHCHECK" for i in final):
        return [_f("DS012", "low", "Final stage has no HEALTHCHECK — orchestrators cannot detect a hung app.",
                   doc.stages[-1].line, "Add a HEALTHCHECK that probes the real service.")]
    return []


def rule_multiple_entry(doc: DockerfileDoc) -> list[Finding]:
    out = []
    for kw in ("CMD", "ENTRYPOINT"):
        hits = [i for i in doc.final_stage_instructions() if i.keyword == kw]
        if len(hits) > 1:
            out.append(_f("DS013", "low",
                          f"{len(hits)} {kw} instructions in the final stage — only the last one takes effect.",
                          hits[0].line, "Keep a single " + kw + "."))
    return out


def rule_workdir(doc: DockerfileDoc) -> list[Finding]:
    out = []
    for ins in doc.by_keyword("WORKDIR"):
        if not ins.args.strip().startswith("/"):
            out.append(_f("DS014", "medium", f"WORKDIR '{ins.args.strip()}' is relative — its result depends on the base image.",
                          ins.line, "Use an absolute WORKDIR path."))
    for ins in doc.by_keyword("RUN"):
        if re.search(r"(^|&&|\;)\s*cd\s+\S+", ins.args):
            out.append(_f("DS015", "low", "RUN uses 'cd' — WORKDIR is clearer and persists across layers.",
                          ins.line, "Replace 'cd X && ...' with WORKDIR."))
    return out


def rule_expose(doc: DockerfileDoc) -> list[Finding]:
    out = []
    for ins in doc.by_keyword("EXPOSE"):
        for tok in ins.args.split():
            port = tok.split("/")[0]
            if not port.isdigit() or not (1 <= int(port) <= 65535):
                out.append(_f("DS016", "medium", f"EXPOSE value '{tok}' is not a valid TCP/UDP port.",
                              ins.line, "Expose a numeric port in 1-65535."))
            elif int(port) < 1024:
                out.append(_f("DS016", "info", f"EXPOSE {port} is a privileged port (<1024).",
                              ins.line, "Prefer a high port and map it on the host."))
    return out


def rule_copy_from_stage(doc: DockerfileDoc) -> list[Finding]:
    out = []
    known = {st.name for st in doc.stages if st.name}
    known |= {str(st.index) for st in doc.stages}
    for ins in doc.by_keyword("COPY"):
        for flag in split_copy_args(ins.args)[0]:
            if flag.startswith("--from="):
                ref = flag.split("=", 1)[1]
                if ref not in known and "/" not in ref and ":" not in ref:
                    out.append(_f("DS017", "high", f"COPY --from={ref} refers to an unknown build stage.",
                                  ins.line, "Define the stage with FROM ... AS " + ref + "."))
    return out


def rule_shell_form_cmd(doc: DockerfileDoc) -> list[Finding]:
    out = []
    for kw in ("CMD", "ENTRYPOINT"):
        for ins in doc.by_keyword(kw):
            if not ins.args.strip().startswith("["):
                out.append(_f("DS018", "low",
                              f"{kw} uses shell form — the app is not PID 1 and will not receive signals directly.",
                              ins.line, 'Use exec form: ' + kw + ' ["app", "arg"].'))
    return out


def rule_legacy_env(doc: DockerfileDoc) -> list[Finding]:
    out = []
    for ins in doc.by_keyword("ENV"):
        tokens = ins.args.split()
        if tokens and "=" not in tokens[0] and len(tokens) > 1:
            out.append(_f("DS019", "info", "ENV uses the legacy 'KEY value' form.",
                          ins.line, "Use ENV KEY=value."))
    return out


def rule_unused_stage(doc: DockerfileDoc) -> list[Finding]:
    if len(doc.stages) < 2:
        return []
    used = set()
    for ins in doc.by_keyword("COPY"):
        for flag in split_copy_args(ins.args)[0]:
            if flag.startswith("--from="):
                used.add(flag.split("=", 1)[1])
    out = []
    for st in doc.stages[:-1]:
        if st.name and st.name not in used and str(st.index) not in used:
            out.append(_f("DS020", "info", f"Build stage '{st.name}' is never consumed by a COPY --from.",
                          st.line, "Remove the stage or copy its artifacts forward."))
    return out


ALL_RULES = [
    rule_unpinned_base, rule_no_digest, rule_apt_hygiene, rule_add_vs_copy,
    rule_broad_copy, rule_root_user, rule_sudo_and_pipes, rule_secrets_in_env,
    rule_healthcheck, rule_multiple_entry, rule_workdir, rule_expose,
    rule_copy_from_stage, rule_shell_form_cmd, rule_legacy_env, rule_unused_stage,
]


def lint(doc: DockerfileDoc) -> list[Finding]:
    findings: list[Finding] = []
    for rule in ALL_RULES:
        findings.extend(rule(doc))
    findings.sort(key=lambda f: (f.line or 0, f.rule_id))
    return findings
