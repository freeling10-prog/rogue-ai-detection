"""``agent-gateway proxy``: the MCP wire proxy as a program in front of one stdio server.

An MCP client starts this instead of the server; it starts the server and
passes messages between them. Each message goes through the policy file's
rules (``proxy_policy.py``) and ``McpWireProxy``.

Log-only is the default. Then the bytes that reach either side are the bytes
the other side sent, and the log says what would have been blocked. Only the
rule codes named in the policy's ``enforce`` block anything. A rule that is not
enforced also does not freeze the session, so one finding does not hide the
next.

A client starts one proxy per server. Proxies whose policies name the same
``session`` share two facts through the state directory: untrusted content was
read, and sensitive data was read. Without it, a page read through one server
would not count when another server is asked to send. Secret fingerprints are
not shared: a secret read through one server is recognised only on that server.

There is no approval prompt here: a call that the gateway would hold for a
person is refused when its rule is enforced.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, BinaryIO, Optional

from .approve import state_dir
from .audit_chain import ChainWriter
from .mcp_proxy import CLIENT_TO_SERVER, ERR_INVALID, SERVER_TO_CLIENT, McpWireProxy, error_response
from .pep import PepConfig, PolicyEngine
from .proxy_policy import ProxyPolicy
from .registry import AgentRecord, Registry
from .schema_integrity_guard import schema_digest
from .taint import SharedState

HMAC_ENV = "AGENT_GATEWAY_HMAC_KEY"
REFUSED = -32000
STALE_S = 7 * 86400
_PASS = frozenset({"allow", "pass", "pinned", "tainted"})
_DECISION_CODE = {"rug_pull": "mcp_rug_pull_detected", "injection_flagged": "tool_output_injection",
                  "schema_denied": "schema_denied", "withheld": "withheld", "invalid": "protocol_invalid",
                  "unmatched": "protocol_unmatched"}


class SessionLink:
    """What this proxy's session has read, shared with the client's other proxies."""

    def __init__(self, root: Path, name: str):
        self.dir = Path(root) / "proxy-sessions" / name
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.started = time.time()
        self.path = self.dir / f"{os.getpid()}-{secrets.token_hex(4)}.json"
        self.state = {"tainted": False, "sensitive": False}
        for old in self.dir.glob("*.json"):
            try:
                if self.started - old.stat().st_mtime > STALE_S:
                    old.unlink()
            except OSError:
                pass

    def publish(self, tainted: bool, sensitive: bool) -> None:
        state = {"tainted": tainted, "sensitive": sensitive}
        if state == self.state:
            return
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({**state, "pid": os.getpid(), "at": time.time()}))
        os.replace(tmp, self.path)
        self.state = state

    def peers(self) -> tuple[bool, bool]:
        """Flags set by a proxy that is running now or that set them after this one started."""
        tainted = sensitive = False
        for path in self.dir.glob("*.json"):
            if path == self.path:
                continue
            try:
                doc = json.loads(path.read_text())
                current = float(doc["at"]) >= self.started or _alive(int(doc["pid"]))
                if current:
                    tainted, sensitive = tainted or bool(doc["tainted"]), sensitive or bool(doc["sensitive"])
            except FileNotFoundError:
                continue
            except (OSError, ValueError, KeyError, TypeError):
                tainted = sensitive = True  # unreadable: assume the worse state
        return tainted, sensitive


def _alive(pid: int) -> bool:
    if os.name != "posix":
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


class _EngineLog:
    """The engine's findings in the proxy's chain, without call arguments, payloads or unlisted names."""

    KEEP = ("ts", "kind", "error", "code", "rule_code", "atlas", "atlas_approximate", "server", "seconds")

    def __init__(self, proxy: "PolicyProxy"):
        self.proxy = proxy

    def append(self, record: dict) -> dict:
        kept = {k: record[k] for k in self.KEEP if k in record and isinstance(record[k], (str, int, float, bool))}
        if "tool" in record:
            kept["tool"] = self.proxy._label(record["tool"])
        return self.proxy.log.append(kept)


class PolicyProxy:
    """One client and one server. Decides what is delivered; moves no bytes itself."""

    def __init__(self, policy: ProxyPolicy, *, log_path: Path, registry_path: Path, link: Optional[SessionLink] = None):
        self.policy = policy
        self.link = link
        self.log = ChainWriter(Path(log_path))
        self.digests: dict[str, str] = {}  # tool name -> definition the server listed last
        self.key = "agk_proxy_" + secrets.token_hex(16)  # exists only in this process
        registry = Registry(path=registry_path)
        registry.agents[self.key] = AgentRecord("mcp-proxy", self.key, "")
        self.registry = registry
        cfg = PepConfig(registry_path=registry_path, alert_log=Path(log_path))
        self.engine = PolicyEngine(registry, shared=SharedState(), cfg=cfg)
        self.engine.chain = _EngineLog(self)  # one writer, one chain
        self.sid = policy.session or "proxy"
        self.core = McpWireProxy(self.engine, self.key, self.sid, policy.server)
        self._lists: set = set()
        self._write(kind="proxy_start", server=policy.server, session=policy.session,
                    enforce="all" if policy.enforce == "all" else sorted(policy.enforce))

    def _write(self, **record: Any) -> None:
        self.log.append({"ts": time.time(), **record})

    def _note(self, direction: str, codes: list, enforced: bool, tool: str = "", why: str = "") -> None:
        self._write(kind="proxy_decision", direction=direction, server=self.policy.server, tool=tool, codes=codes,
                    why=why, verdict="DENY" if enforced else "WOULD_DENY", enforced=enforced)

    def _label(self, name: Any) -> str:
        """A tool name for the log. One the server never listed is unchecked text."""
        return name if isinstance(name, str) and name in self.digests else "(unlisted)"

    # --- entry point ----------------------------------------------------------

    def handle(self, direction: str, raw: bytes) -> tuple[list[bytes], list[bytes]]:
        """``(deliver, send back)`` for one line."""
        try:
            return self._handle(direction, raw)
        except Exception as exc:  # noqa: BLE001 - a crash must not decide by accident
            enforced = not self.policy.log_only
            self._note(direction, ["gateway_error"], enforced, why=type(exc).__name__)
            if not enforced:
                return [raw], []
            return self._refuse(direction, _parse(raw), "gateway_error", "the gateway could not check this message")

    def _handle(self, direction: str, raw: bytes) -> tuple[list[bytes], list[bytes]]:
        msg = _parse(raw)
        self._flagged = False  # a rule of the policy file already logged this message
        if direction == CLIENT_TO_SERVER:
            self._pull_peers()
            refusal = self._own_rules(msg)
            if refusal is not None:
                return refusal
        elif isinstance(msg, dict):
            self._note_listing(msg)
        result = self.core.handle_line(direction, raw)
        if direction == SERVER_TO_CLIENT:
            self._push_state()  # before the client can see the content
        params = msg.get("params") if isinstance(msg, dict) and isinstance(msg.get("params"), dict) else {}
        is_call = isinstance(msg, dict) and msg.get("method") == "tools/call"
        if result.decision in _PASS:
            if is_call and not self._flagged:
                self._write(kind="proxy_decision", direction=direction, server=self.policy.server,
                            tool=self._label(params.get("name")), codes=[], verdict="ALLOW", enforced=False)
            return self._deliver(direction, raw, msg, result.forward)
        code = self._code(result)
        enforced = self.policy.enforces(code)
        self._note(direction, [code], enforced, self._label(params.get("name")) if is_call else "")
        if enforced:
            shown = [self._hide(m) if direction == SERVER_TO_CLIENT else m for m in result.forward]
            return [_line(m) for m in shown], [_line(m) for m in result.reply]
        self.registry.agents[self.key].frozen_until = 0.0
        if isinstance(msg, dict):
            self.core.observe_delivered(direction, msg)
        return self._deliver(direction, raw, msg, [])

    def _deliver(self, direction: str, raw: bytes, msg: Any, forward: list) -> tuple[list[bytes], list[bytes]]:
        """The original bytes in log-only mode, else what the gateway passed on."""
        if self.policy.log_only:
            return [raw], []
        messages = forward or ([msg] if isinstance(msg, dict) else [])
        if not messages:
            return [raw], []
        return [_line(self._hide(m) if direction == SERVER_TO_CLIENT else m) for m in messages], []

    def _hide(self, msg: dict) -> dict:
        """A tools/list answer without the tools an enforced list rules out."""
        if msg.get("id") is None or _idkey(msg) not in self._lists:
            return msg
        self._lists.discard(_idkey(msg))
        result = msg.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            return msg
        return {**msg, "result": {**result, "tools": [t for t in result["tools"] if not self._hidden(t)]}}

    def _hidden(self, tool: Any) -> bool:
        hit = self.policy.list_violation(str(tool.get("name"))) if isinstance(tool, dict) else None
        return hit is not None and self.policy.enforces(hit[0])

    @staticmethod
    def _code(result: Any) -> str:
        detail = result.detail if isinstance(result.detail, dict) else {}
        schema = detail.get("schema")
        if result.decision == "schema_denied" and isinstance(schema, list) and schema:
            return str(schema[0].get("code") or "schema_denied").lower()
        return str(detail.get("error") or _DECISION_CODE.get(result.decision) or "refused").lower()

    # --- the policy file's own rules ------------------------------------------

    def _own_rules(self, msg: Any) -> Optional[tuple[list[bytes], list[bytes]]]:
        if not isinstance(msg, dict):
            return None
        if msg.get("method") == "tools/list" and "id" in msg:
            self._lists.add(_idkey(msg))
        if msg.get("method") != "tools/call" or not isinstance(msg.get("params"), dict):
            return None
        name, args = msg["params"].get("name"), msg["params"].get("arguments")
        name = name if isinstance(name, str) else ""
        found = self.policy.violations(name, args if isinstance(args, dict) else {}, self.digests.get(name))
        if not found:
            return None
        self._flagged = True
        blocking = next((f for f in found if self.policy.enforces(f[0])), None)
        self._note(CLIENT_TO_SERVER, [c for c, _ in found], blocking is not None, self._label(name),
                   "; ".join(w for _, w in found))
        if blocking is None:
            return None
        return self._refuse(CLIENT_TO_SERVER, msg, *blocking)

    @staticmethod
    def _refuse(direction: str, msg: Any, code: str, why: str) -> tuple[list[bytes], list[bytes]]:
        rid = msg.get("id") if isinstance(msg, dict) else None
        if isinstance(msg, dict) and "id" not in msg:
            return [], []
        err = _line(error_response(rid, REFUSED if msg is not None else ERR_INVALID,
                                   f"AgentGate refused this: {why}", {"error": code}))
        if direction == SERVER_TO_CLIENT and isinstance(msg, dict) and "method" not in msg:
            return [err], []  # the client is waiting on this id
        return [], [err]

    def _note_listing(self, msg: dict) -> None:
        if msg.get("id") is None or _idkey(msg) not in self._lists or not isinstance(msg.get("result"), dict):
            return
        for tool in msg["result"].get("tools") or []:
            if isinstance(tool, dict) and isinstance(tool.get("name"), str):
                self.digests[tool["name"]] = schema_digest(tool)

    # --- shared session -------------------------------------------------------

    def _pull_peers(self) -> None:
        if self.link is None:
            return
        tainted, sensitive = self.link.peers()
        sess = self.engine.get_session(self.sid, self.key)
        if tainted and not sess.tainted:
            self.engine.mark_untrusted_ingest(self.key, self.sid, "mcp.peer_server")
        if sensitive and not sess.sensitive_read:
            sess.mark_sensitive()

    def _push_state(self) -> None:
        if self.link is not None:
            sess = self.engine.get_session(self.sid, self.key)
            self.link.publish(sess.tainted, sess.sensitive_read)


def _parse(raw: bytes) -> Any:
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        return None


def _idkey(msg: dict) -> str:
    return json.dumps(msg.get("id"), default=str)


def _line(message: dict) -> bytes:
    return json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n"


def default_log_path(server: str) -> Path:
    logs = state_dir() / "proxy-logs"
    logs.mkdir(parents=True, exist_ok=True, mode=0o700)
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    return logs / f"{re.sub(r'[^A-Za-z0-9._-]', '_', server)}-{stamp}-{os.getpid()}.jsonl"


def run(policy: ProxyPolicy, command: list[str], *, log_path: Optional[Path], registry_path: Path,
        client_in: Optional[BinaryIO] = None, client_out: Optional[BinaryIO] = None) -> int:
    """Start the server and pass messages until either side closes."""
    client_in = client_in or sys.stdin.buffer
    client_out = client_out or sys.stdout.buffer
    env = {k: v for k, v in os.environ.items() if k != HMAC_ENV}  # the server must not hold the gateway's key
    os.environ.setdefault(HMAC_ENV, secrets.token_hex(32))
    link = SessionLink(state_dir(), policy.session) if policy.session else None
    path = log_path or default_log_path(policy.server)
    proxy = PolicyProxy(policy, log_path=path, registry_path=registry_path, link=link)
    try:
        proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env)
    except OSError as exc:
        print(f"agent-gateway proxy: cannot start {command[0]}: {exc.strerror or exc}", file=sys.stderr)
        return 127
    mode = "log-only" if policy.log_only else "enforcing " + (
        "all rules" if policy.enforce == "all" else ", ".join(sorted(policy.enforce)))
    print(f"agent-gateway proxy: {policy.server}, {mode}, log {path}", file=sys.stderr, flush=True)
    decide, to_client, to_server = threading.Lock(), threading.Lock(), threading.Lock()

    def write(stream: BinaryIO, lock: threading.Lock, lines: list[bytes]) -> None:
        with lock:
            for line in lines:
                stream.write(line if line.endswith(b"\n") else line + b"\n")
            stream.flush()

    def upstream() -> None:
        try:
            for raw in iter(client_in.readline, b""):
                if not raw.strip():
                    continue
                with decide:
                    deliver, back = proxy.handle(CLIENT_TO_SERVER, raw)
                if back:
                    write(client_out, to_client, back)
                if deliver:
                    write(proc.stdin, to_server, deliver)
        except (OSError, ValueError):
            pass
        finally:
            _shut(proc)

    def on_term(_signum: int, _frame: Any) -> None:
        raise SystemExit(143)

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, on_term)
    threading.Thread(target=upstream, daemon=True).start()
    try:
        for raw in iter(proc.stdout.readline, b""):
            if not raw.strip():
                continue
            with decide:
                deliver, back = proxy.handle(SERVER_TO_CLIENT, raw)
            if back:
                try:
                    write(proc.stdin, to_server, back)
                except (OSError, ValueError):
                    pass
            if deliver:
                write(client_out, to_client, deliver)
        return proc.wait()
    except BrokenPipeError:
        return 0
    finally:
        _shut(proc)


def _shut(proc: subprocess.Popen) -> None:
    try:
        proc.stdin.close()
    except (OSError, ValueError):
        pass
    for end in (None, proc.terminate, proc.kill):
        if end is not None:
            end()
        try:
            proc.wait(timeout=5)
            return
        except subprocess.TimeoutExpired:
            continue
