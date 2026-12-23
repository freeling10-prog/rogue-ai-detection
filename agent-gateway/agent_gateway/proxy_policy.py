"""Policy file for ``agent-gateway proxy``: tool lists, definition pins, argument rules, what is enforced.

::

    {
      "server": "crm",
      "session": "my-agent",
      "enforce": [],
      "allow_tools": ["lookup_contact"],
      "deny_tools": ["delete_contact"],
      "pins": {"lookup_contact": "<sha256>"},
      "arguments": {"query": {"sql":  {"kind": "read_only_sql"},
                              "path": {"kind": "path", "roots": ["/srv/data"]},
                              "url":  {"kind": "url", "hosts": ["api.example.com"]}}}
    }

``enforce`` is ``[]`` by default: every decision is logged and nothing is
blocked. It is either a list of rule codes or ``"all"``. ``allow_tools`` left
out means no allow list; an empty list allows nothing.

The rules read text. A path rule does not resolve symlinks on the server's
disk, a URL rule does not resolve DNS or follow redirects, and the SQL rule is
a keyword check, not a substitute for a read-only database role.
"""
from __future__ import annotations

import json
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, Union
from urllib.parse import unquote, urlsplit

from .egress_uri_guard import classify
from .mcp_blueprint import validate_read_only_sql
from .schema_integrity_guard import schema_digest
from .taint import CORE_MCP_SERVERS

TOOL_DENIED = "tool_denied"
TOOL_NOT_ALLOWED = "tool_not_allowed"
DEFINITION_CHANGED = "tool_definition_changed"
ARGUMENT_REFUSED = "argument_refused"
KINDS = ("read_only_sql", "path", "url")
_FIELDS = {"server", "session", "enforce", "allow_tools", "deny_tools", "pins", "arguments"}
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_CODE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,79}")


class PolicyError(ValueError):
    """The policy file is not usable. The proxy does not start on one."""


def _strings(doc: dict, key: str) -> Optional[frozenset]:
    value = doc.get(key)
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise PolicyError(f"{key} must be a list of names")
    return frozenset(value)


@dataclass(frozen=True)
class ProxyPolicy:
    server: str
    session: str = ""
    enforce: Union[str, frozenset] = frozenset()
    allow_tools: Optional[frozenset] = None
    deny_tools: frozenset = frozenset()
    pins: Optional[dict] = None
    arguments: dict = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path) -> "ProxyPolicy":
        try:
            doc = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise PolicyError(f"cannot read the policy {path}: {exc}") from None
        return cls.parse(doc)

    @classmethod
    def parse(cls, doc: Any) -> "ProxyPolicy":
        if not isinstance(doc, dict):
            raise PolicyError("the policy must be a JSON object")
        unknown = set(doc) - _FIELDS
        if unknown:  # a misspelled rule must not be dropped silently
            raise PolicyError("unknown policy field: " + ", ".join(sorted(unknown)))
        for key in ("server", "session"):
            value = doc.get(key, "" if key == "session" else None)
            if not isinstance(value, str) or (not _NAME.fullmatch(value) and not (key == "session" and value == "")):
                raise PolicyError(f"{key} must be 1 to 64 letters, digits, dots, dashes or underscores")
        if doc["server"].lower() in CORE_MCP_SERVERS:
            raise PolicyError(f'"{doc["server"]}" is reserved for the gateway\'s own servers; pick another name')
        enforce = doc.get("enforce", [])
        if enforce != "all":
            if not isinstance(enforce, list) or not all(isinstance(c, str) and _CODE.fullmatch(c) for c in enforce):
                raise PolicyError('enforce must be "all" or a list of rule codes')
            enforce = frozenset(c.lower() for c in enforce)
        pins = doc.get("pins")
        if pins is not None and (not isinstance(pins, dict) or not all(
                isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v) for v in pins.values())):
            raise PolicyError("pins must map tool names to SHA-256 digests")
        rules = doc.get("arguments", {})
        if not isinstance(rules, dict):
            raise PolicyError("arguments must be an object")
        for tool, by_arg in rules.items():
            if not isinstance(by_arg, dict):
                raise PolicyError(f"arguments.{tool} must be an object")
            for arg, rule in by_arg.items():
                where = f"arguments.{tool}.{arg}"
                if not isinstance(rule, dict) or rule.get("kind") not in KINDS:
                    raise PolicyError(f"{where}: kind must be one of {', '.join(KINDS)}")
                needs = {"path": "roots", "url": "hosts"}.get(rule["kind"])
                if set(rule) - {"kind", needs}:
                    raise PolicyError(f"{where}: unknown field")
                if needs and not _strings(rule, needs):
                    raise PolicyError(f"{where}: {needs} must be a non-empty list")
                if needs == "roots" and not all(r.startswith("/") for r in rule["roots"]):
                    raise PolicyError(f"{where}: roots must be absolute paths")
        return cls(server=doc["server"], session=doc.get("session", ""), enforce=enforce,
                   allow_tools=_strings(doc, "allow_tools"), deny_tools=_strings(doc, "deny_tools") or frozenset(),
                   pins=pins, arguments=rules)

    def enforces(self, code: str) -> bool:
        return self.enforce == "all" or code.lower() in self.enforce

    @property
    def log_only(self) -> bool:
        return not self.enforce

    def list_violation(self, tool: str) -> Optional[tuple[str, str]]:
        if tool in self.deny_tools:
            return TOOL_DENIED, "on the deny list"
        if self.allow_tools is not None and tool not in self.allow_tools:
            return TOOL_NOT_ALLOWED, "not on the allow list"
        return None

    def violations(self, tool: str, arguments: dict, digest: Optional[str] = None) -> list[tuple[str, str]]:
        """Every broken rule as ``(code, why)``. ``digest`` is the definition the server listed last."""
        found = []
        listed = self.list_violation(tool)
        if listed:
            found.append(listed)
        if self.pins is not None and (digest is None or self.pins.get(tool) != digest):
            found.append((DEFINITION_CHANGED, "its definition is not the pinned one"))
        for arg, rule in (self.arguments.get(tool) or {}).items():
            if arg in arguments:
                why = _check_argument(rule, arguments[arg])
                if why:
                    found.append((ARGUMENT_REFUSED, f"{arg}: {why}"))
        return found


def _check_argument(rule: dict, value: Any) -> str:
    if isinstance(value, list):
        return next((why for why in (_check_argument(rule, v) for v in value) if why), "")
    if not isinstance(value, str):
        return "not a string"
    if rule["kind"] == "read_only_sql":
        try:
            validate_read_only_sql(value)
        except ValueError as exc:
            return str(exc)
        return ""
    if rule["kind"] == "path":
        text = unquote(value)
        if "\\" in text or "\0" in text or "%" in text or not text.startswith("/"):
            return "not a plain absolute path"
        if ".." in text.split("/"):
            return "contains .."
        path = posixpath.normpath("/" + text.lstrip("/"))
        roots = [posixpath.normpath("/" + r.lstrip("/")) for r in rule["roots"]]
        return "" if any(path == r or path.startswith(r.rstrip("/") + "/") for r in roots) else "outside the allowed roots"
    if any(c in value for c in "\\\r\n\t\0 "):
        return "not a plain URL"
    try:
        parts = urlsplit(value)
        host = (parts.hostname or "").rstrip(".").lower()
    except ValueError:
        return "not a URL"
    if parts.scheme not in ("http", "https") or parts.username is not None or parts.password is not None:
        return "not a plain http(s) URL"
    if host not in {h.lower() for h in rule["hosts"]}:
        return "host is not allowed"
    return "" if classify(value).verdict != "deny" else "internal or metadata address"


def starter_policy(server: str, tools: list) -> dict:
    """A log-only policy that allows and pins exactly the tools listed now."""
    named = {t["name"]: t for t in tools if isinstance(t, dict) and isinstance(t.get("name"), str) and t["name"]}
    doc = {"server": server, "session": "", "enforce": [], "allow_tools": sorted(named), "deny_tools": [],
           "pins": {n: schema_digest(named[n]) for n in sorted(named)}, "arguments": {}}
    ProxyPolicy.parse(doc)
    return doc
