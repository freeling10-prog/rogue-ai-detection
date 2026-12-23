"""``agent-gateway proxy-test``: replay expected decisions against a proxy policy.

A case is a short conversation with one server, answered from the file, so no
server runs. Every decision is compared whether or not its rule is enforced::

    [{"name": "send after a web page is refused",
      "session": {"tainted": true, "sensitive": false},
      "steps": [{"tool": "lookup_contact", "arguments": {"email": "a@example.com"},
                 "result": "found", "expect": "allow"},
                {"tool": "send_note", "arguments": {"body": "hi"},
                 "expect": "deny", "code": "post_taint_outbound_gated"}]}]

``session`` stands for what the client's other servers returned before.
A tool missing from the listing, or pinned at another definition, is a failure
too, so a changed server is caught before it ships.
"""
from __future__ import annotations

import json
import os
import secrets
import sys
import tempfile
from dataclasses import replace
from pathlib import Path
from typing import Any, Optional

from .classify_tools import clean, load_tools
from .mcp_proxy import CLIENT_TO_SERVER, SERVER_TO_CLIENT
from .proxy_policy import PolicyError, ProxyPolicy
from .sarif_export import build_sarif, validate_sarif
from .schema_integrity_guard import schema_digest
from .stdio_proxy import HMAC_ENV, PolicyProxy, _line


def load_cases(path: Path) -> list:
    try:
        cases = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise PolicyError(f"cannot read the cases {path}: {exc}") from None
    if not isinstance(cases, list) or not cases:
        raise PolicyError("the cases file must be a non-empty JSON list")
    for i, case in enumerate(cases):
        steps = case.get("steps") if isinstance(case, dict) else None
        if not isinstance(steps, list) or not steps or not all(
                isinstance(s, dict) and isinstance(s.get("tool"), str) and s.get("expect") in ("allow", "deny")
                and isinstance(s.get("arguments", {}), dict) for s in steps):
            raise PolicyError(f'case {i + 1}: needs steps, each with a tool and expect "allow" or "deny"')
    return cases


def check(policy: ProxyPolicy, tools: list, cases: list, registry_path: Path) -> list[dict]:
    """Failures as ``{"case", "problem"}``."""
    failures = []
    listed = {t["name"]: schema_digest(t) for t in tools if isinstance(t, dict) and isinstance(t.get("name"), str)}
    for name, digest in (policy.pins or {}).items():
        if listed.get(name) != digest:
            failures.append({"case": "pins", "problem": f"{clean(name, 80)}: " + (
                "definition changed since it was pinned" if name in listed else "pinned but no longer listed")})
    for name in sorted((policy.allow_tools or frozenset()) - set(listed)):
        failures.append({"case": "allow_tools", "problem": f"{clean(name, 80)}: allowed but not listed"})
    policy = replace(policy, enforce=frozenset())  # a blocked step must not change the next one
    with tempfile.TemporaryDirectory() as tmp:
        for i, case in enumerate(cases):
            log = Path(tmp) / f"{i}.jsonl"
            proxy = PolicyProxy(policy, log_path=log, registry_path=registry_path)
            for problem in _replay(proxy, tools, case, log):
                failures.append({"case": clean(case.get("name") or f"case {i + 1}", 120), "problem": problem})
    return failures


def _codes(log: Path, start: int) -> tuple[list[str], int]:
    lines = log.read_text(encoding="utf-8").splitlines()
    rows = [json.loads(line) for line in lines[start:]]
    return [c for r in rows if r.get("kind") == "proxy_decision" and r.get("direction") == CLIENT_TO_SERVER
            for c in r["codes"]], len(lines)


def _replay(proxy: PolicyProxy, tools: list, case: dict, log: Path) -> list[str]:
    problems = []
    session = case.get("session") if isinstance(case.get("session"), dict) else {}
    proxy.handle(CLIENT_TO_SERVER, _line({"jsonrpc": "2.0", "id": 0, "method": "tools/list"}))
    proxy.handle(SERVER_TO_CLIENT, _line({"jsonrpc": "2.0", "id": 0, "result": {"tools": tools}}))
    if session.get("tainted"):
        proxy.engine.mark_untrusted_ingest(proxy.key, proxy.sid, "mcp.peer_server")
    if session.get("sensitive"):
        proxy.engine.get_session(proxy.sid, proxy.key).mark_sensitive()
    seen = _codes(log, 0)[1]
    for n, step in enumerate(case["steps"], 1):
        proxy.handle(CLIENT_TO_SERVER, _line({"jsonrpc": "2.0", "id": n, "method": "tools/call", "params": {
            "name": step["tool"], "arguments": step.get("arguments", {})}}))
        codes, seen = _codes(log, seen)
        got, want = "deny" if codes else "allow", step["expect"]
        where = f"step {n} ({clean(step['tool'], 80)})"
        if got != want:
            problems.append(f"{where}: expected {want}, got {got}" + (f" ({', '.join(codes)})" if codes else ""))
        elif want == "deny" and step.get("code") and step["code"] not in codes:
            problems.append(f"{where}: refused by {', '.join(codes)}, expected {clean(step['code'], 80)}")
        proxy.handle(SERVER_TO_CLIENT, _line({"jsonrpc": "2.0", "id": n, "result": {
            "content": [{"type": "text", "text": str(step.get("result", "ok"))}]}}))
        seen = _codes(log, seen)[1]
    return problems


def main(policy_path: Path, tools_path: Path, cases_path: Path, registry_path: Path, sarif: Optional[Path]) -> int:
    os.environ.setdefault(HMAC_ENV, secrets.token_hex(32))
    policy, tools, cases = ProxyPolicy.load(policy_path), load_tools(tools_path), load_cases(cases_path)
    failures = check(policy, tools, cases, registry_path)
    if sarif is not None:
        doc: dict[str, Any] = build_sarif({"findings_preview": [
            {"rule_id": "policy_regression", "title": f"{f['case']}: {f['problem']}", "session": f["case"]}
            for f in failures]}, source_log=str(policy_path))
        errors = validate_sarif(doc)
        if errors:
            raise PolicyError("internal: invalid SARIF: " + errors[0])
        sarif.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    for f in failures:
        print(f"FAIL {f['case']}: {f['problem']}", file=sys.stderr)
    print(f"{len(cases)} cases, {len(failures)} failures")
    return 1 if failures else 0
