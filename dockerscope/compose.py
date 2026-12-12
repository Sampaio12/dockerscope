"""docker-compose analysis.

Includes a small indentation-based YAML-subset parser (maps, lists, scalars,
inline lists/maps) sufficient for typical compose files — no PyYAML needed.
It only reads; it never starts containers.
"""
from __future__ import annotations

import re

from .models import Finding
from .rules import SECRET_KEY_RE


# ---------------------------------------------------------------- mini YAML
def _strip_comment(line: str) -> str:
    in_s = in_d = False
    for i, ch in enumerate(line):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d and (i == 0 or line[i - 1] in " \t"):
            return line[:i]
    return line


def _scalar(raw: str):
    s = raw.strip()
    if s in ("", "~", "null", "Null", "NULL"):
        return None
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        return s[1:-1]
    low = s.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        return [] if not inner else [_scalar(p) for p in inner.split(",")]
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        out = {}
        if inner:
            for part in inner.split(","):
                if ":" in part:
                    k, v = part.split(":", 1)
                    out[str(_scalar(k))] = _scalar(v)
        return out
    try:
        return int(s)
    except ValueError:
        pass
    try:
        return float(s)
    except ValueError:
        return s


def parse_yaml_subset(text: str):
    """Parse the YAML subset used by compose files into dicts/lists/scalars."""
    lines: list[tuple[int, str]] = []
    for raw in text.splitlines():
        clean = _strip_comment(raw).rstrip()
        if not clean.strip():
            continue
        indent = len(clean) - len(clean.lstrip(" "))
        lines.append((indent, clean.strip()))

    pos = 0

    def parse_block(indent: int):
        nonlocal pos
        if pos >= len(lines):
            return None
        if lines[pos][1].startswith("- ") or lines[pos][1] == "-":
            items = []
            while pos < len(lines) and lines[pos][0] == indent and (
                lines[pos][1].startswith("- ") or lines[pos][1] == "-"
            ):
                content = lines[pos][1][1:].strip()
                if not content:
                    pos += 1
                    items.append(parse_block(indent + 1) if pos < len(lines) else None)
                elif ":" in content and not content.startswith(("'", '"')):
                    # inline start of a map inside a list item
                    key, _, val = content.partition(":")
                    item = {}
                    pos += 1
                    item[str(_scalar(key))] = (
                        _scalar(val) if val.strip() else
                        (parse_block(lines[pos][0]) if pos < len(lines) and lines[pos][0] > indent else None)
                    )
                    while pos < len(lines) and lines[pos][0] > indent:
                        sub_indent = lines[pos][0]
                        sub = parse_block(sub_indent)
                        if isinstance(sub, dict):
                            item.update(sub)
                        else:
                            break
                    items.append(item)
                else:
                    items.append(_scalar(content))
                    pos += 1
            return items
        mapping: dict = {}
        while pos < len(lines) and lines[pos][0] == indent and not lines[pos][1].startswith("- "):
            content = lines[pos][1]
            key, _, val = content.partition(":")
            key = str(_scalar(key))
            pos += 1
            if val.strip():
                mapping[key] = _scalar(val)
            elif pos < len(lines) and lines[pos][0] > indent:
                mapping[key] = parse_block(lines[pos][0])
            else:
                mapping[key] = None
        return mapping

    if not lines:
        return {}
    return parse_block(lines[0][0]) or {}


# ------------------------------------------------------------------- checks
def _f(rule_id, severity, message, source, hint=""):
    return Finding(rule_id=rule_id, severity=severity, message=message,
                   line=None, source=source, hint=hint)


def _env_pairs(env) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if isinstance(env, dict):
        pairs = [(str(k), "" if v is None else str(v)) for k, v in env.items()]
    elif isinstance(env, list):
        for item in env:
            s = str(item)
            if "=" in s:
                k, v = s.split("=", 1)
                pairs.append((k, v))
            else:
                pairs.append((s, ""))
    return pairs


def analyze_compose(data: dict) -> list[Finding]:
    findings: list[Finding] = []
    services = data.get("services") if isinstance(data, dict) else None
    if not isinstance(services, dict):
        return [_f("CS000", "high", "No 'services' mapping found — is this a compose file?", "compose")]
    for name, svc in services.items():
        src = f"compose:{name}"
        if not isinstance(svc, dict):
            continue
        if svc.get("privileged") is True:
            findings.append(_f("CS001", "critical",
                               f"Service '{name}' runs privileged — full host device access.",
                               src, "Drop privileged; grant only the capabilities you need."))
        if str(svc.get("network_mode", "")).lower() == "host":
            findings.append(_f("CS002", "high",
                               f"Service '{name}' uses host networking — no port isolation.",
                               src, "Use bridge networking and explicit port mappings."))
        for vol in svc.get("volumes") or []:
            v = str(vol)
            host_part = v.split(":")[0]
            if "docker.sock" in v:
                findings.append(_f("CS003", "critical",
                                   f"Service '{name}' mounts the Docker socket — container escape by design.",
                                   src, "Avoid /var/run/docker.sock unless the tool truly manages Docker."))
            if host_part in ("/", "/etc", "/root") or host_part.startswith("/etc/"):
                findings.append(_f("CS003", "high",
                                   f"Service '{name}' bind-mounts sensitive host path '{host_part}'.",
                                   src, "Mount the narrowest directory possible, read-only if you can."))
            if v.endswith(":ro") is False and host_part.startswith("/") and "sock" not in v:
                findings.append(_f("CS004", "low",
                                   f"Service '{name}' bind-mounts '{host_part}' read-write.",
                                   src, "Add ':ro' when the container does not need to write."))
        image = str(svc.get("image", ""))
        if image and (":" not in image.rsplit("/", 1)[-1] or image.endswith(":latest")):
            findings.append(_f("CS005", "high",
                               f"Service '{name}' image '{image}' is unpinned or uses latest.",
                               src, "Pin an exact image tag or digest."))
        for key, value in _env_pairs(svc.get("environment")):
            if SECRET_KEY_RE.search(key) and value and "$" not in value:
                findings.append(_f("CS006", "critical",
                                   f"Service '{name}' hard-codes secret-like variable {key} in compose.",
                                   src, "Use an .env file excluded from git, or a secrets manager."))
        for cap in svc.get("cap_add") or []:
            if str(cap).upper() in ("SYS_ADMIN", "ALL", "NET_ADMIN", "SYS_PTRACE"):
                findings.append(_f("CS007", "high",
                                   f"Service '{name}' adds powerful capability {cap}.",
                                   src, "Grant the minimum capability set; prefer cap_drop: [ALL]."))
        ports = svc.get("ports") or []
        for p in ports:
            s = str(p)
            host = s.split(":")[0] if ":" in s else ""
            if host in ("0.0.0.0", "") and ":" in s:
                findings.append(_f("CS008", "info",
                                   f"Service '{name}' publishes '{s}' on all interfaces.",
                                   src, "Bind to 127.0.0.1 when only local access is needed."))
        if "restart" not in svc:
            findings.append(_f("CS009", "low",
                               f"Service '{name}' has no restart policy.",
                               src, "Set restart: unless-stopped (or a deliberate policy)."))
        if "healthcheck" not in svc:
            findings.append(_f("CS010", "info",
                               f"Service '{name}' has no healthcheck.",
                               src, "Add a healthcheck so depends_on: condition: service_healthy works."))
    return findings


def lint_compose_text(text: str) -> list[Finding]:
    return analyze_compose(parse_yaml_subset(text))
