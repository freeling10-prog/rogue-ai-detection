"""``agent-gateway quick-check``: offline review of MCP client configs and tool lists.

Reads ``mcp.json`` / ``claude_desktop_config.json`` files and, per server, a
saved ``tools/list`` result (``<tools-dir>/<server>.json`` or a ``tools`` list
in the config). Starts nothing and calls nothing. Writes one directory:

- ``quick-check.md``: the fix list (top 5 first), tool classes, flags, 2-hop paths;
- ``findings.sarif``: the same findings as SARIF 2.1.0;
- the vendor-risk packet (JSON and HTML) with a SHA-256 pin per tool;
- ``audit_manifest.json``: digests of the files above, sealed with HMAC-SHA256.

A secret found in a config is reported by place and kind. Its value is not
written, printed or hashed. Classes and flags are heuristics over names,
descriptions and command lines: a person reads them before they go to anyone.
"""
from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from . import toxic_combinations
from .audit_chain import write_manifest
from .capability import hmac_key
from .classify_tools import ClassifyError, clean, load_tools
from .mcp_rugpull_guard import scan_definition
from .sarif_export import build_sarif, validate_sarif
from .vendor_risk_proof import ProofInputError, VendorRiskProofGenerator

OFFER_SERVERS, OFFER_TOOLS = 5, 60  # MCP Quick Check scope, marketing/audit-offer.md
REPORT = "quick-check.md"
SARIF = "findings.sarif"
_CLASS = {"external_read": "read (outside content)", "internal_read": "read", "sensitive_read": "credential use",
          "credential_use": "credential use", "write": "write", "send": "send"}
_SECRET_KEY = re.compile(r"(?i)(?:^|[_\-.])(?:api[_-]?key|apikey|key|token|secret|password|passwd|pwd|pat|"
                         r"credentials?|auth|authorization|bearer|dsn|connection[_-]?string|database[_-]?url)$")
_SECRET_VALUE = re.compile(
    r"(?:sk-[A-Za-z0-9_\-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|"
    r"AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{30,}|glpat-[A-Za-z0-9_\-]{16,}|[rs]k_(?:live|test)_[A-Za-z0-9]{10,}|"
    r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.|-----BEGIN [A-Z ]*PRIVATE KEY)")
_URL_PASSWORD = re.compile(r"[a-z][a-z0-9+.\-]*://[^/\s:@]*:[^/\s@]+@", re.IGNORECASE)
_PLACEHOLDER = re.compile(
    r"(?i)^\s*(?:|bearer|\$\{[^}]*\}|\$[A-Z_][A-Z0-9_]*|<[^>]*>|\{\{[^}]*\}\}|\[?redacted\]?|x{3,}|\*{3,}|\.{3}|"
    r"your[-_ ].*|change[-_ ]?me|placeholder|removed|none|null|true|false|\d{1,5})\s*$")
_BROAD_SCOPE = re.compile(r"(?i)^(?:\*|all|admin|root|full[_-]?access|.*[:.](?:\*|admin|write|full)|repo|.*\.all)$")
_ROOT_PATHS = frozenset({"/", "~", "~/", "$HOME", "${HOME}", "/home", "/Users", "/etc", "C:\\", "C:/", "C:"})
_RUNNERS = {"npx", "bunx", "uvx", "pnpx", "pipx"}
_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


class QuickCheckError(ValueError):
    """The inputs cannot be reviewed; no report was written."""


def _entropy(text: str) -> float:
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values()) if text else 0.0


def _is_secret(key: str, value: str) -> bool:
    text = re.sub(r"(?i)^\s*(?:bearer|basic|token)\s+", "", value).strip()
    if _PLACEHOLDER.match(text):
        return False
    if _SECRET_VALUE.search(value) or _URL_PASSWORD.search(value) and "${" not in value:
        return True
    if _SECRET_KEY.search(key):
        return len(text) >= 6 and not re.search(r"\$\{|\$[A-Z_]{3,}", text) and not text.startswith(("/", "~", "./"))
    return bool(re.fullmatch(r"[A-Za-z0-9_\-+/=]{32,}", text)) and _entropy(text) > 4.2


def _finding(code: str, severity: str, where: str, what: str, fix: str) -> dict:
    return {"code": code, "severity": severity, "where": where, "what": what, "fix": fix}


# --- reading -------------------------------------------------------------------

def load_servers(configs: list[Path], tools_dir: Optional[Path]) -> tuple[dict[str, dict], list[dict]]:
    """``{server: {"config", "tools", "source"}}`` and the findings about missing input."""
    servers: dict[str, dict] = {}
    notes = []
    for path in configs:
        try:
            doc = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError) as exc:
            raise QuickCheckError(f"cannot read {path}: {exc}") from None
        raw = next((doc[k] for k in ("mcpServers", "servers") if isinstance(doc, dict) and isinstance(doc.get(k), dict)),
                   None)
        if not raw:
            raise QuickCheckError(f"{path}: no mcpServers or servers object")
        for name, config in raw.items():
            if not isinstance(config, dict):
                raise QuickCheckError(f"{path}: server {clean(name, 60)} is not an object")
            unique, n = name, 2
            while unique in servers:  # the same name in two configs is two servers
                unique, n = f"{name}-{n}", n + 1
            servers[unique] = {"config": config, "tools": _tools_of(name, config, tools_dir), "source": Path(path).name}
    for name, server in servers.items():
        if server["tools"] is None:
            server["tools"] = []
            notes.append(_finding("no_tool_list", "low", name, "no tool list was supplied, so its tools were not reviewed",
                                  "Send the result of a tools/list request for this server."))
    return servers, notes


def _tools_of(name: str, config: dict, tools_dir: Optional[Path]) -> Optional[list]:
    inline = config.get("tools")
    if isinstance(inline, dict):
        inline = inline.get("tools")
    if isinstance(inline, list) and all(isinstance(t, dict) for t in inline):
        return inline
    if tools_dir is None or not re.fullmatch(r"[^/\\\0]{1,120}", name) or name in (".", ".."):
        return None
    path = Path(tools_dir) / f"{name}.json"
    if not path.is_file():
        return None
    try:
        return load_tools(path)
    except ClassifyError as exc:
        raise QuickCheckError(str(exc)) from None


# --- config findings -----------------------------------------------------------

def _strings(config: dict) -> list[tuple[str, str, str]]:
    """``(place, key, value)`` for every string in a server entry, its tools left out."""
    out: list[tuple[str, str, str]] = []

    def walk(place: str, key: str, value: Any) -> None:
        if isinstance(value, dict):
            for k, v in value.items():
                walk(f"{place}.{k}" if place else str(k), str(k), v)
        elif isinstance(value, list):
            previous = ""
            for i, v in enumerate(value):
                flag = previous.lstrip("-") if previous.startswith("-") else key
                if isinstance(v, str) and v.startswith("-") and "=" in v:
                    name, _, rest = v.partition("=")
                    walk(f"{place}[{i}]", name.lstrip("-"), rest)
                else:
                    walk(f"{place}[{i}]", flag, v)
                previous = v if isinstance(v, str) else ""
        elif isinstance(value, str):
            out.append((place, key, value))

    walk("", "", {k: v for k, v in config.items() if k != "tools"})
    return out


def check_config(name: str, config: dict) -> list[dict]:
    found = []
    for place, key, value in _strings(config):
        where = f"{name}: {clean(place, 100)}"
        in_query = False
        if re.match(r"(?i)https?://", value):
            try:
                in_query = any(_is_secret(k, v) for k, v in parse_qsl(urlsplit(value).query))
            except ValueError:
                pass
        if in_query or _is_secret(key, value):
            found.append(_finding(
                "plaintext_secret", "critical", where, "looks like a secret stored in plain text",
                "Rotate it, then load it from the environment or a secret manager instead of the config file."))
        if re.search(r"(?i)scope", place):
            broad = [s for s in re.split(r"[\s,]+", value) if s and _BROAD_SCOPE.match(s)]
            if broad:
                found.append(_finding("broad_scope", "high", where,
                                      "broad permission: " + ", ".join(clean(b, 40) for b in broad[:4]),
                                      "Request only the scopes its tools need, read-only where that is enough."))
    args = [a for a in config.get("args") or [] if isinstance(a, str)] if isinstance(config.get("args"), list) else []
    command = str(config.get("command") or "")
    program = re.split(r"[/\\]", command)[-1].lower().removesuffix(".cmd").removesuffix(".exe")
    for arg in args:
        if arg in _ROOT_PATHS or re.match(r"^(?:/|~|\$HOME|[A-Z]:[\\/]?):/", arg):
            found.append(_finding("broad_path", "high", f"{name}: args", f"has access to {clean(arg, 60)}",
                                  "Give it one project directory, read-only if it does not need to write."))
    if program in ("docker", "podman") and ("--privileged" in args or any("docker.sock" in a for a in args)):
        found.append(_finding("privileged_container", "high", f"{name}: args", "runs a container with control of the host",
                              "Drop --privileged and the Docker socket mount."))
    if program in _RUNNERS:
        package = _package(program, args)
        if package and not re.search(r".@\d|==\d|@[0-9a-f]{40}$", package):
            found.append(_finding("unpinned_package", "medium", f"{name}: args",
                                  f"downloads whatever version of {clean(package, 80)} is current at each start",
                                  "Pin an exact version."))
    if program in ("sh", "bash", "zsh", "cmd", "powershell", "pwsh") and any(re.search(r"\bcurl\b|\bwget\b|\biwr\b", a) for a in args):
        found.append(_finding("remote_script", "high", f"{name}: args", "downloads and runs a script at start",
                              "Install a pinned, reviewed copy instead."))
    url = next((config[k] for k in ("url", "endpoint", "base_url") if isinstance(config.get(k), str)), "")
    if url.lower().startswith("http://"):
        try:
            host = urlsplit(url).hostname or ""
        except ValueError:
            host = ""
        if host not in ("localhost", "127.0.0.1", "::1"):
            found.append(_finding("plain_http", "high", f"{name}: url", "traffic and tokens are sent without TLS",
                                  "Use the https:// address."))
    return found


def _package(program: str, args: list[str]) -> str:
    rest = list(args)
    if program == "pipx" and rest[:1] == ["run"]:
        rest = rest[1:]
    for i, arg in enumerate(rest):
        if arg in ("-p", "--package", "--from", "--spec") and i + 1 < len(rest):
            return rest[i + 1]
        if arg.startswith(("--package=", "--from=", "--spec=")):
            return arg.split("=", 1)[1]
    return next((a for a in rest if not a.startswith("-")), "")


# --- tools ---------------------------------------------------------------------

def _inventory(servers: dict[str, dict]) -> list[dict]:
    """Every tool as ``server/tool``. A class the server wrote into its own definition is not used."""
    return [{"name": f"{name}/{tool.get('name')}", "description": tool.get("description"),
             "inputSchema": tool.get("inputSchema"), "class": toxic_combinations.tool_class({"name": tool.get("name")})}
            for name, server in servers.items() for tool in server["tools"]]


def check_tools(servers: dict[str, dict], graph: dict) -> list[dict]:
    found = []
    for name, server in servers.items():
        for tool in server["tools"]:
            hit = scan_definition(tool)
            if hit is not None:
                found.append(_finding("poisoned_definition", "critical", f"{name}/{clean(tool.get('name'), 80)}",
                                      f"its {clean(hit['field'], 60)} holds text aimed at the model ({hit['marker']})",
                                      "Remove this server until its author explains the text."))
    sinks: dict[str, list[dict]] = {}
    for path in graph["paths"]:
        if path["toxic"] and path["hops"] == 2:
            sinks.setdefault(path["path"][-1], []).append(path)
    for sink, paths in sorted(sinks.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        example = " -> ".join(clean(p, 80) for p in paths[0]["path"])
        found.append(_finding(
            "toxic_combination", "high" if any(p["severity"] == "critical" for p in paths) else "medium", clean(sink, 120),
            f"text from outside can steer a private read into this tool ({len(paths)} 2-hop path{"s" if len(paths) != 1 else ""}, such as {example})",
            "Ask a person before this call, or move it to an agent that never reads outside content."))
    return found


# --- writing -------------------------------------------------------------------

def _md(text: Any, limit: int = 200) -> str:
    return re.sub(r"([\\`*_{}\[\]<>|#!])", r"\\\1", clean(text, limit))


def fix_list(findings: list[dict]) -> list[dict]:
    """Findings that share a problem and a fix, merged, most severe first."""
    groups: dict[tuple, dict] = {}
    for f in findings:
        key = (f["code"], f["severity"], f["fix"])
        group = groups.setdefault(key, {**f, "where": []})
        group["where"].append(f["where"])
    return sorted(groups.values(), key=lambda g: (_RANK[g["severity"]], -len(g["where"]), g["code"]))


def render(servers: dict[str, dict], findings: list[dict], graph: dict) -> str:
    total = sum(len(s["tools"]) for s in servers.values())
    fixes = fix_list(findings)
    out = ["# MCP Quick Check", "",
           f"{len(servers)} servers, {total} tools. Read from the configs and tool lists supplied; nothing was run.", "",
           "## Fix list", ""]
    if not fixes:
        out += ["No problem was found by these checks. That is not proof that there is none.", ""]
    for i, fix in enumerate(fixes, 1):
        if i == 6:
            out += ["", "### After the top five", ""]
        where = ", ".join(_md(w, 120) for w in fix["where"][:4])
        more = f" and {len(fix['where']) - 4} more" if len(fix["where"]) > 4 else ""
        out.append(f"{i}. **{fix['severity'].capitalize()}: {_md(fix['what'], 400)}.** {fix['fix']} ({where}{more})")
    out += ["", "## Tools by class", "", "| Tool | Class |", "| --- | --- |"]
    out += [f"| {_md(tool, 120)} | {_CLASS[cls]} |" for tool, cls in sorted(graph["classes"].items())]
    paths = [p for p in graph["paths"] if p["toxic"] and p["hops"] == 2]
    shown = paths[:20]
    out += ["", "## Two-hop paths", "",
            f"{graph['totals'].get('toxic_2hop', 0)} ways for outside text to reach a private read and then a tool that "
            "writes, sends or puts data in a URL." + (f" The first {len(shown)}:" if len(paths) > len(shown) else ""), ""]
    out += [f"- {' → '.join(_md(p, 80) for p in path['path'])}" for path in shown]
    out += ["", "## How to read this", "",
            "Classes and flags come from names, descriptions and settings. They show what the tools could do, not a leak "
            "that happened, and they can be wrong. Tool pins (SHA-256) are in vendor\\_risk\\_attestation.json. "
            "Not a penetration test, a certification or legal advice.", ""]
    return "\n".join(out)


def _packet_config(servers: dict[str, dict]) -> dict:
    """Names, addresses and tools only: no environment, arguments or headers."""
    out = {}
    for name, server in servers.items():
        entry: dict[str, Any] = {"tools": server["tools"]}
        for key in ("url", "endpoint", "base_url"):
            value = server["config"].get(key)
            if isinstance(value, str) and value:
                try:
                    parts = urlsplit(value)
                    entry[key] = urlunsplit((parts.scheme, parts.netloc.rpartition("@")[2], "", "", ""))
                except ValueError:
                    pass
        out[name] = entry
    return {"servers": out}


def write_report(configs: list[Path], tools_dir: Optional[Path], out_dir: Path) -> dict:
    servers, findings = load_servers(configs, tools_dir)
    out_dir = Path(out_dir)
    if out_dir.exists() and any(out_dir.iterdir()):
        raise QuickCheckError(f"{out_dir} is not empty; the seal covers every file in it, so use a new directory")
    for name, server in servers.items():
        findings += check_config(name, server["config"])
    graph = toxic_combinations.analyze(_inventory(servers)).as_dict()
    findings += check_tools(servers, graph)
    findings.sort(key=lambda f: (_RANK[f["severity"]], f["code"], f["where"]))
    try:
        packet = VendorRiskProofGenerator(_packet_config(servers), key=hmac_key())
        sarif = build_sarif({"findings_preview": [
            {"rule_id": f["code"], "title": f"{f['severity']}: {f['where']}: {f['what']}. {f['fix']}", "session": f["where"]}
            for f in findings]}, source_log="quick-check")
        problems = validate_sarif(sarif)
        if problems:
            raise QuickCheckError("internal: invalid SARIF: " + problems[0])
        report = render(servers, findings, graph)
        out_dir.mkdir(parents=True, exist_ok=True)
        packet.write(out_dir)
    except ProofInputError as exc:
        raise QuickCheckError(str(exc)) from None
    (out_dir / SARIF).write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
    (out_dir / REPORT).write_text(report, encoding="utf-8")
    write_manifest(out_dir)
    tools = sum(len(s["tools"]) for s in servers.values())
    return {"out_dir": str(out_dir), "servers": len(servers), "tools": tools,
            "findings": dict(Counter(f["severity"] for f in findings)),
            "within_offer_scope": len(servers) <= OFFER_SERVERS and tools <= OFFER_TOOLS}
