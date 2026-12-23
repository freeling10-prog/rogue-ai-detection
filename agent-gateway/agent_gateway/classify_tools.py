"""``agent-gateway classify-tools``: review one MCP server's tools and approve its reads.

The gateway treats a tool it does not know as a write, so after untrusted
content most third-party lookups are held. ``declared_read_tools`` in the
registry file lifts that for one tool at one schema digest. This command fills
it in: it lists the tools, suggests a class for each, and records only the
reads the operator approves.

The suggestion is a guess from text the server wrote. It is never applied on
its own, and a server's ``readOnlyHint`` can lower a suggestion but not raise
one. A tool the gateway would refuse anyway cannot be approved. Every other
class is shown for information: those tools stay held as writes.

Tools come from a saved ``tools/list`` result, or from a stdio server started
with the command after ``--``. Starting a server runs that program.
"""
from __future__ import annotations

import json
import os
import queue
import re
import subprocess
import tempfile
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from .mcp_capability_manifest_guard import DEFAULT_MAX_TOOLS, NAMESPACE_FLOOD, McpCapabilityManifestGuard
from .mcp_rugpull_guard import scan_definition
from .pep import _REFERENCE_PIN_FIELDS, load_declared_reads
from .registry_pin_validator import Denied, make_pin
from .schema_integrity_guard import schema_digest
from .taint import CORE_MCP_SERVERS, TOOL_EGRESS
from .toxic_combinations import tool_class

READ = "read"          # suggested for approval
UNSURE = "unsure"      # asked, without a recommendation
HELD = "held"          # not asked; --approve can still name it
REFUSED = "refused"    # the gateway refuses the tool; cannot be approved

PROTOCOL_VERSION = "2025-06-18"
MAX_PAGES = 50
MAX_TOOLS = 2000
MAX_MESSAGE_BYTES = 16 * 1024 * 1024

_READ_VERBS = frozenset(
    "get list search read find lookup query fetch show describe view count check browse inspect compare "
    "status info stats summary history".split())
# Not reads, wherever they stand in the name.
_ACTION_WORDS = frozenset(
    "create update delete remove send write insert upload publish execute exec eval modify edit replace cancel "
    "approve reject submit pay transfer purchase buy sell refund grant revoke invite install uninstall deploy "
    "restart reboot kill terminate drop truncate purge wipe erase rename move merge upsert save append "
    "subscribe unsubscribe shell bash invoke trigger enable disable reset clear withdraw sign mint "
    "register authenticate login logout destroy archive restore revert overwrite patch acknowledge ack".split())
# Actions as a verb, plain nouns after a read verb (get_commit, list_runs, get_order).
_ACTION_VERBS = _ACTION_WORDS | frozenset(
    "add set put post run start stop push commit order email mail message notify share book schedule make open "
    "close call mark reply comment tweet import export sync assign star fork pin lock unlock do use launch "
    "apply request build generate connect click type press fill download".split())
_DESCRIPTION_ACTION = re.compile(
    r"\b(?:creat(?:e|es|ing)|updat(?:e|es|ing)|delet(?:e|es|ing)|remov(?:e|es|ing)|send(?:s|ing)?|"
    r"writ(?:e|es|ing)|insert(?:s|ing)?|modif(?:y|ies|ying)|execut(?:e|es|ing)|upload(?:s|ing)?|"
    r"publish(?:es|ing)?|overwrit(?:e|es|ing)|purchas(?:e|es|ing)|transfer(?:s|ring)?|charg(?:e|es|ing)|"
    r"mark(?:s|ing)?\b.{0,30}\bas|sav(?:e|es|ing)|stor(?:e|es|ing)|trigger(?:s|ing)?|submit(?:s|ting)?|"
    r"buy(?:s|ing)?|pay(?:s|ing|ment)?|costs?|bill(?:s|ed|ing)?|start(?:s|ing)?|cancel(?:s|ling|ing)?)\b",
    re.IGNORECASE)
_PAYLOAD_ARGS = frozenset(
    "body data payload content message text html headers method command cmd code script sql statement "
    "webhook callback recipient recipients to".split())


class ClassifyError(ValueError):
    """The review cannot be done; nothing was written."""


@dataclass
class ToolReview:
    name: str
    description: str
    args: tuple
    sha256: str
    verdict: str
    tool_class: str
    reasons: list = field(default_factory=list)
    approved: bool = False   # a matching entry is already in the registry
    changed: bool = False    # an entry exists for another definition of this tool

    def as_dict(self) -> dict:
        return {"tool": self.name, "suggestion": self.verdict, "class": self.tool_class, "args": list(self.args),
                "sha256": self.sha256, "reasons": self.reasons, "approved": self.approved, "changed": self.changed}


def clean(text: Any, limit: int = 160) -> str:
    """Server text, safe for a terminal: no control, format or bidi characters, one line."""
    out = "".join(" " if c.isspace() else c if unicodedata.category(c)[0] != "C" else "?"
                  for c in str(text or "")[: limit * 8])
    out = " ".join(out.split())
    return out if len(out) <= limit else out[: limit - 3] + "..."


def _words(name: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower()
    return [w for w in re.split(r"[^a-z0-9]+", spaced) if w]


def _arg_names(tool: dict) -> tuple:
    schema = tool.get("inputSchema")
    props = schema.get("properties") if isinstance(schema, dict) else None
    return tuple(str(k) for k in props if str(k)) if isinstance(props, dict) else ()


def suggest(tool: dict) -> tuple[str, str, list[str]]:
    """``(verdict, class, reasons)`` for one definition, from its name, text and arguments."""
    words = _words(str(tool.get("name") or ""))
    cls = tool_class({"name": tool.get("name")})
    verbs = [w for w in words if w in _READ_VERBS or w in _ACTION_VERBS]
    action = next((w for w in words if w in _ACTION_WORDS), None)
    if action is None and verbs and verbs[0] not in _READ_VERBS:
        action = verbs[0]
    if action is not None:
        return HELD, cls if cls in ("send", "credential_use") else "write", [f'"{action}" in the name']
    if cls in ("sensitive_read", "credential_use"):
        return HELD, "sensitive_read", ["the name suggests credentials or other secrets"]
    doubts = []
    if not verbs:
        doubts.append("the name does not say what it does")
    hit = _DESCRIPTION_ACTION.search(str(tool.get("description") or ""))
    if hit:
        doubts.append(f'the description says "{clean(hit.group(0), 40)}"')
    if not str(tool.get("description") or "").strip():
        doubts.append("no description")
    payload = [a for a in _arg_names(tool) if set(_words(a)) & _PAYLOAD_ARGS]
    if payload:
        doubts.append("takes free content: " + ", ".join(clean(a, 40) for a in payload[:4]))
    hints = tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {}
    if hints.get("readOnlyHint") is False:
        doubts.append("the server says it is not read-only")
    elif hints.get("destructiveHint") is True and hints.get("readOnlyHint") is not True:
        doubts.append("the server says it can be destructive")
    if doubts:
        return UNSURE, "unknown", doubts
    kind = "external_read" if cls == "external_read" else "internal_read"
    return READ, kind, [f'"{verbs[0]}" in the name, nothing that suggests a change']


def review(server: str, tools: list, registry: dict, *, profile: Optional[str] = None,
           max_tools: int = DEFAULT_MAX_TOOLS) -> list[ToolReview]:
    """Suggest a class for every tool and match it against the registry's entries.

    ``profile`` and ``max_tools`` are the gateway's ``mcp_server_profiles`` entry
    and ``max_tools_per_server``, for an operator who changed them.
    """
    declared, _ = load_declared_reads(registry.get("declared_read_tools"))
    named = [t for t in tools if isinstance(t, dict) and isinstance(t.get("name"), str) and t["name"]]
    guard = McpCapabilityManifestGuard(profiles={server: profile} if profile else None, max_tools_per_server=max_tools)
    refused = {v.tool: v.code for v in guard.register_listing(server, named) if not v.ok}
    for name, code in refused.items():
        if code == NAMESPACE_FLOOD:
            refused[name] = f"past its limit of {max_tools} tools per server"
    names = [t["name"] for t in named]
    out: list[ToolReview] = []
    for tool in named:
        name = tool["name"]
        if any(r.name == name for r in out):
            continue
        verdict, cls, reasons = suggest(tool)
        problem = _refusal(server, tool, names, refused)
        if problem:
            verdict, cls, reasons = REFUSED, "refused", [problem]
        args, digest = _arg_names(tool), schema_digest(tool)
        entry = declared.get((server, name))
        same = entry is not None and entry.sha256 == digest and entry.args == frozenset(args)
        out.append(ToolReview(name, str(tool.get("description") or ""), args, digest, verdict, cls, reasons,
                              approved=same and verdict != REFUSED, changed=entry is not None and not same))
    return out


def _refusal(server: str, tool: dict, names: list[str], refused: dict[str, str]) -> str:
    name = tool["name"]
    if names.count(name) > 1:
        return "listed more than once under the same name"
    if name in TOOL_EGRESS:
        return "a gateway tool has this name, so the gateway's own class applies"
    hit = scan_definition(tool)
    if hit is not None:
        return f"possible hidden instructions in its definition ({clean(hit['marker'], 60)})"
    if name in refused:
        return f"the gateway refuses it ({clean(refused[name], 60)})"
    descriptor = {k: tool[k] for k in _REFERENCE_PIN_FIELDS if k in tool}
    try:
        make_pin(server, name, json.dumps(descriptor, ensure_ascii=False, sort_keys=True, separators=(",", ":")))
    except Denied as exc:
        if str(exc) == "METADATA_LINT":
            return "suspicious text in its title or description"
    except (ValueError, RecursionError):
        return "its definition is not valid JSON data"
    return ""


# --- where the tools come from -------------------------------------------------

def _tool_list(doc: Any) -> list:
    if isinstance(doc, dict) and isinstance(doc.get("result"), dict):
        doc = doc["result"]
    if isinstance(doc, dict):
        if doc.get("nextCursor"):
            raise ClassifyError("this is one page of a longer tool list (it has a nextCursor); save every page")
        doc = doc.get("tools")
    if not isinstance(doc, list):
        raise ClassifyError("no tool list found; expected the result of an MCP tools/list request")
    return doc


def load_tools(path: Path) -> list:
    try:
        return _tool_list(json.loads(Path(path).read_text(encoding="utf-8")))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ClassifyError(f"cannot read {path}: {exc}") from None


def list_stdio_tools(command: list[str], timeout_s: float = 60.0) -> list:
    """Start a stdio MCP server, ask it for ``tools/list``, stop it. No tool is called."""
    deadline = time.monotonic() + timeout_s
    with tempfile.TemporaryFile() as errors:
        try:
            proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors)
        except OSError as exc:
            raise ClassifyError(f"cannot start {command[0]}: {exc.strerror or exc}") from None
        lines: queue.Queue = queue.Queue(maxsize=1000)

        def pump() -> None:
            try:
                while True:
                    line = proc.stdout.readline(MAX_MESSAGE_BYTES + 1)
                    lines.put(line)
                    if not line or len(line) > MAX_MESSAGE_BYTES:
                        return
            except (OSError, ValueError):
                lines.put(b"")

        threading.Thread(target=pump, daemon=True).start()

        def send(message: dict) -> None:
            try:
                proc.stdin.write(json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n")
                proc.stdin.flush()
            except OSError:
                pass  # the server is gone; the next read reports it

        def ask(rid: int, method: str, params: dict) -> dict:
            send({"id": rid, "method": method, "params": params})
            while True:
                try:
                    line = lines.get(timeout=max(0.0, deadline - time.monotonic()))
                except queue.Empty:
                    raise ClassifyError(f"the server did not answer {method} within {timeout_s:g} seconds") from None
                if not line:
                    errors.seek(max(0, errors.seek(0, os.SEEK_END) - 600))
                    tail = clean(errors.read().decode("utf-8", "replace"), 400)
                    raise ClassifyError(f"the server stopped before answering {method}"
                                        + (f": {tail}" if tail else ""))
                if len(line) > MAX_MESSAGE_BYTES:
                    raise ClassifyError("the server sent a message that is too large")
                try:
                    msg = json.loads(line)
                except (ValueError, RecursionError):
                    continue  # a log line on stdout
                if not isinstance(msg, dict) or msg.get("id") != rid or "method" in msg:
                    continue
                if isinstance(msg.get("result"), dict):
                    return msg["result"]
                error = msg.get("error")
                raise ClassifyError(f"the server refused {method}: "
                                    + clean(error.get("message") if isinstance(error, dict) else error))

        try:
            ask(1, "initialize", {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                                  "clientInfo": {"name": "agent-gateway-classify-tools", "version": "1"}})
            send({"method": "notifications/initialized"})
            tools: list = []
            cursor = None
            for page in range(MAX_PAGES):
                result = ask(2 + page, "tools/list", {"cursor": cursor} if cursor else {})
                cursor = result.get("nextCursor")
                tools += _tool_list({"tools": result.get("tools")})
                if len(tools) > MAX_TOOLS:
                    raise ClassifyError(f"the server lists more than {MAX_TOOLS} tools")
                if not cursor:
                    return tools
            raise ClassifyError(f"the tool list did not end after {MAX_PAGES} pages")
        finally:
            _stop(proc)


def _stop(proc: subprocess.Popen) -> None:
    try:
        proc.stdin.close()  # the MCP way to end a stdio server
    except OSError:
        pass
    for end in (lambda: None, proc.terminate, proc.kill):
        end()
        try:
            proc.wait(timeout=2)
            return
        except subprocess.TimeoutExpired:
            continue


# --- the registry file ---------------------------------------------------------

def load_registry(path: Path) -> dict:
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ClassifyError(f"cannot read the registry {path}: {exc}") from None
    if not isinstance(doc, dict):
        raise ClassifyError(f"the registry {path} is not a JSON object")
    if not isinstance(doc.get("declared_read_tools", []), list):
        raise ClassifyError(f"declared_read_tools in {path} is not a list; fix it by hand first")
    return doc


def save_entries(path: Path, server: str, approve: list[ToolReview], revoke: list[str]) -> None:
    """Replace the entries for the named tools only, in one atomic write."""
    path = Path(path).resolve()
    doc = load_registry(path)  # again: the review may have taken minutes
    touched = {r.name for r in approve} | set(revoke)
    kept = [e for e in doc.get("declared_read_tools", [])
            if not (isinstance(e, dict) and e.get("server") == server and e.get("tool") in touched)]
    doc["declared_read_tools"] = kept + [
        {"server": server, "tool": r.name, "sha256": r.sha256, "args": sorted(r.args)} for r in approve]
    try:
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    except OSError as exc:
        raise ClassifyError(f"cannot write {path}: {exc.strerror or exc}") from None
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        os.chmod(tmp, path.stat().st_mode & 0o7777)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


# --- the command ---------------------------------------------------------------

def _show(item: ToolReview, out: Callable[[str], None]) -> None:
    mark = "approved" if item.approved else item.verdict
    label = "" if item.tool_class in ("unknown", "refused") else f" ({item.tool_class})"
    out(f"  [{mark}] {clean(item.name, 80)}{label}")
    if item.description:
        out(f"      server's text: {clean(item.description)}")
    out("      arguments: " + (clean(", ".join(item.args), 200) or "none"))
    out("      why: " + "; ".join(item.reasons))
    if item.changed:
        out("      its definition is not the one approved before, so that approval no longer applies")


def run(server: str, tools: list, registry_path: Path, *, approve: Optional[list[str]] = None,
        revoke: Optional[list[str]] = None, ask: Optional[Callable[[str], str]] = None,
        out: Callable[[str], None] = print, as_json: bool = False, profile: Optional[str] = None,
        max_tools: int = DEFAULT_MAX_TOOLS) -> int:
    """Review ``tools`` and store approvals. ``ask`` None means never prompt."""
    if not server.strip():
        raise ClassifyError("the server name is empty")
    registry = load_registry(registry_path)
    core = {str(s).lower() for s in registry.get("core_mcp_servers") or CORE_MCP_SERVERS}
    if server.lower() in core:
        raise ClassifyError(f'"{server}" is a core server; declared reads apply only to third-party servers')
    items = review(server, tools, registry, profile=profile, max_tools=max_tools)
    by_name = {r.name: r for r in items}
    known = {e.get("tool") for e in registry.get("declared_read_tools", [])
             if isinstance(e, dict) and e.get("server") == server}
    approve, revoke = list(approve or []), list(revoke or [])
    if set(approve) & set(revoke):
        raise ClassifyError("the same tool is both approved and revoked")
    for name in approve:
        if name not in by_name:
            raise ClassifyError(f'"{clean(name)}" is not in this tool list; nothing was changed')
        if by_name[name].verdict == REFUSED:
            raise ClassifyError(f'"{clean(name)}" cannot be approved: {by_name[name].reasons[0]}; nothing was changed')
    for name in revoke:
        if name not in known:
            raise ClassifyError(f'"{clean(name)}" has no approval on this server; nothing was changed')

    chosen = [by_name[n] for n in dict.fromkeys(approve)]
    if as_json:
        if chosen or revoke:
            save_entries(registry_path, server, chosen, revoke)
        out(json.dumps({"server": server, "registry": str(registry_path), "approved": [r.name for r in chosen],
                        "revoked": revoke, "tools": [r.as_dict() for r in items]}, indent=2))
        return 0

    order = {READ: 0, UNSURE: 1, HELD: 2, REFUSED: 3}
    items.sort(key=lambda r: (not r.approved, order[r.verdict]))
    counts = {v: sum(r.verdict == v for r in items) for v in order}
    out(f"{clean(server)}: {len(items)} tools. Suggested reads: {counts[READ]}, unsure: {counts[UNSURE]}, "
        f"held as writes: {counts[HELD]}, refused: {counts[REFUSED]}.")
    out("Suggestions are guesses from text the server wrote. Approve a tool only if you know it changes nothing.")
    interactive = ask is not None and not approve and not revoke
    stopped = False
    for item in items:
        out("")
        _show(item, out)
        if not interactive or stopped or item.approved or item.verdict not in (READ, UNSURE):
            continue
        while True:
            answer = ask("      Approve as a read? [y/N/q] ").strip().lower()
            if answer in ("", "n", "no", "y", "yes", "q", "quit"):
                break
        if answer in ("y", "yes"):
            chosen.append(item)
        stopped = answer in ("q", "quit")
        if stopped:
            break
    out("")
    if not chosen and not revoke:
        out("Nothing was changed." if interactive or not items else
            "Nothing was changed. Run this in a terminal to be asked, or name tools with --approve.")
        return 0
    save_entries(registry_path, server, chosen, revoke)
    if chosen:
        out("Approved as reads: " + ", ".join(clean(r.name, 80) for r in chosen))
    if revoke:
        out("Revoked: " + ", ".join(clean(n, 80) for n in revoke))
    out(f"Saved to {registry_path}. Restart the gateway to use it.")
    out(f'The approvals apply to the server name "{clean(server)}" and stop applying if a tool\'s definition changes.')
    return 0
