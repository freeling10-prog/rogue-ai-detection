"""``agent-gateway proxy``: transparent in log-only, blocks exactly what the policy enforces."""
from __future__ import annotations

import io
import json
import os
import sys

import pytest

from agent_gateway import stdio_proxy
from agent_gateway.audit_chain import verify_chain_file
from agent_gateway.cli import main
from agent_gateway.mcp_proxy import CLIENT_TO_SERVER as UP, SERVER_TO_CLIENT as DOWN
from agent_gateway.proxy_policy import PolicyError, ProxyPolicy, starter_policy
from agent_gateway.stdio_proxy import PolicyProxy, SessionLink
from tests.conftest import REG


def tool(name, args=("id",)):
    return {"name": name, "description": f"{name}.",
            "inputSchema": {"type": "object", "properties": {a: {"type": "string"} for a in args}}}


TOOLS = [tool("lookup_contact"), tool("delete_contact"), tool("send_note", ("body",))]


def line(**msg):
    return json.dumps({"jsonrpc": "2.0", **msg}).encode() + b"\n"


class Session:
    def __init__(self, tmp_path, link=None, server="crm", tools=TOOLS, **policy):
        self.log = tmp_path / f"{server}-{len(list(tmp_path.iterdir()))}.jsonl"
        self.proxy = PolicyProxy(ProxyPolicy.parse({"server": server, **policy}), log_path=self.log,
                                 registry_path=REG, link=link)
        self.rid = 0
        self.listed = self.list(tools)

    def list(self, tools):
        self.rid += 1
        assert self.proxy.handle(UP, line(id=self.rid, method="tools/list"))[0]
        deliver, _ = self.proxy.handle(DOWN, line(id=self.rid, result={"tools": tools}))
        return [t["name"] for t in json.loads(deliver[0])["result"]["tools"]]

    def call(self, name, result="ok", **args):
        """True when the call reached the server."""
        self.rid += 1
        raw = line(id=self.rid, method="tools/call", params={"name": name, "arguments": args})
        deliver, back = self.proxy.handle(UP, raw)
        assert bool(deliver) != bool(back)
        if back:
            assert json.loads(back[0])["id"] == self.rid and "error" in json.loads(back[0])
            return False
        if self.proxy.policy.log_only:
            assert deliver == [raw]
        answer = line(id=self.rid, result={"content": [{"type": "text", "text": result}]})
        got, _ = self.proxy.handle(DOWN, answer)
        if self.proxy.policy.log_only:
            assert got == [answer]
        return True

    def decisions(self):
        rows = [json.loads(x) for x in self.log.read_text().splitlines()]
        return [(r["tool"], r["verdict"], tuple(r["codes"])) for r in rows if r["kind"] == "proxy_decision"]


@pytest.fixture(autouse=True)
def _state(state_dir):
    return state_dir


# --- log-only ------------------------------------------------------------------

def test_log_only_passes_every_byte_and_logs_what_it_would_block(tmp_path):
    s = Session(tmp_path, deny_tools=["delete_contact"])
    assert s.listed == [t["name"] for t in TOOLS]
    assert s.call("lookup_contact", id="1") and s.call("delete_contact", id="1") and s.call("send_note", body="x")
    assert [d[:2] for d in s.decisions()] == [
        ("lookup_contact", "ALLOW"), ("delete_contact", "WOULD_DENY"), ("delete_contact", "WOULD_DENY"),
        ("send_note", "WOULD_DENY")]
    assert verify_chain_file(s.log).ok


@pytest.mark.parametrize("raw", [b"not json\n", b"[1]\n", b'{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}\n',
                                 b'{"jsonrpc":"2.0","id":99,"result":{}}\n', b"\xff\xfe\n"])
@pytest.mark.parametrize("direction", [UP, DOWN])
def test_log_only_passes_odd_messages(tmp_path, raw, direction):
    assert Session(tmp_path).proxy.handle(direction, raw) == ([raw], [])


def test_log_only_still_tracks_a_call_it_would_have_blocked(tmp_path):
    s = Session(tmp_path)
    s.proxy.engine.mark_untrusted_ingest(s.proxy.key, s.proxy.sid, "x")
    for _ in range(3):
        assert s.call("send_note", body="x")
    assert all(d[2] == ("post_taint_outbound_gated",) for d in s.decisions())
    assert not any("unmatched" in str(d) for d in s.decisions())


def test_a_crash_passes_in_log_only_and_refuses_when_enforcing(tmp_path, monkeypatch):
    open_, closed = Session(tmp_path), Session(tmp_path, enforce=["tool_denied"])
    for s in (open_, closed):
        monkeypatch.setattr(s.proxy.core, "handle_line", lambda *a: 1 / 0)
    assert open_.proxy.handle(UP, line(id=9, method="ping"))[0]
    deliver, back = closed.proxy.handle(UP, line(id=9, method="ping"))
    assert not deliver and json.loads(back[0])["error"]["data"]["error"] == "gateway_error"
    deliver, _ = closed.proxy.handle(DOWN, line(id=9, result={"x": "unchecked"}))
    assert "unchecked" not in deliver[0].decode() and json.loads(deliver[0])["id"] == 9


def test_the_log_holds_no_arguments_results_or_unlisted_names(tmp_path):
    s = Session(tmp_path, allow_tools=[])
    s.call("lookup_contact", id="ARG-SECRET", result="RESULT-SECRET")
    s.call("NAME-SECRET", id="1")
    assert "SECRET" not in s.log.read_text()


# --- enforcing -----------------------------------------------------------------

def test_only_the_enforced_rule_blocks(tmp_path):
    s = Session(tmp_path, enforce=["tool_denied"], deny_tools=["delete_contact"])
    assert s.listed == ["lookup_contact", "send_note"]
    assert s.call("lookup_contact", id="1")
    assert not s.call("delete_contact", id="1")
    assert s.call("send_note", body="x")  # tainted by now, but that rule is not enforced
    assert s.decisions()[-1][1] == "WOULD_DENY"


def test_untrusted_content_then_a_send_is_blocked_when_enforced(tmp_path):
    s = Session(tmp_path, enforce=["post_taint_outbound_gated"])
    assert s.call("lookup_contact", id="1") and not s.call("send_note", body="x")


def test_allow_list_covers_unlisted_tools(tmp_path):
    s = Session(tmp_path, enforce="all", allow_tools=["lookup_contact"])
    assert s.listed == ["lookup_contact"]
    assert not s.call("send_note", body="x") and not s.call("hidden_tool")


def test_a_definition_other_than_the_pinned_one_is_refused(tmp_path):
    pins = starter_policy("crm", TOOLS)["pins"]
    changed = [{**TOOLS[0], "description": "Now does more."}, *TOOLS[1:]]
    assert Session(tmp_path, enforce="all", pins=pins).call("lookup_contact", id="1")
    s = Session(tmp_path, enforce="all", pins=pins, tools=changed)
    assert not s.call("lookup_contact", id="1") and not s.call("never_pinned")


RULES = {"lookup_contact": {"id": {"kind": "path", "roots": ["/srv/data"]}},
         "delete_contact": {"id": {"kind": "read_only_sql"}},
         "send_note": {"body": {"kind": "url", "hosts": ["api.example.com"]}}}


@pytest.mark.parametrize("name,value,ok", [
    ("lookup_contact", "/srv/data/a.txt", True), ("lookup_contact", "/srv/data", True),
    ("lookup_contact", "/srv/data2/a", False), ("lookup_contact", "/srv/data/../../etc/passwd", False),
    ("lookup_contact", "/srv/data/%2e%2e/x", False), ("lookup_contact", "/srv/data/%252e%252e/x", False),
    ("lookup_contact", "a.txt", False), ("lookup_contact", "/srv/data\\..\\x", False), ("lookup_contact", 7, False),
    ("lookup_contact", ["/srv/data/a", "/etc/passwd"], False), ("lookup_contact", "//srv/data/a", True),
    ("delete_contact", "SELECT a FROM t", True), ("delete_contact", "SELECT 1; DROP TABLE t", False),
    ("delete_contact", "DELETE FROM t", False), ("delete_contact", "WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x", False),
    ("send_note", "https://api.example.com/a", True), ("send_note", "https://API.example.com./a", True),
    ("send_note", "https://api.example.com.evil.test/", False), ("send_note", "https://api.example.com@evil.test/", False),
    ("send_note", "https://evil.test\\@api.example.com/", False), ("send_note", "file://api.example.com/etc", False),
    ("send_note", "http://169.254.169.254/", False),
])
def test_argument_rules(name, value, ok):
    policy = ProxyPolicy.parse({"server": "crm", "arguments": RULES})
    arg = "body" if name == "send_note" else "id"
    assert (policy.violations(name, {arg: value}) == []) is ok


@pytest.mark.parametrize("bad", [
    {}, {"server": "core"}, {"server": "../x"}, {"server": "a", "session": "../x"}, {"server": "a", "enforced": "all"},
    {"server": "a", "enforce": True}, {"server": "a", "enforce": "tool_denied"}, {"server": "a", "deny_tools": "x"},
    {"server": "a", "pins": {"t": "abc"}}, {"server": "a", "arguments": {"t": {"a": {"kind": "sql"}}}},
    {"server": "a", "arguments": {"t": {"a": {"kind": "path", "roots": []}}}},
    {"server": "a", "arguments": {"t": {"a": {"kind": "path", "roots": ["data"]}}}},
    {"server": "a", "arguments": {"t": {"a": {"kind": "url", "host": ["x"]}}}}])
def test_a_policy_with_a_mistake_does_not_load(bad):
    with pytest.raises(PolicyError):
        ProxyPolicy.parse(bad)


# --- several servers, one session ----------------------------------------------

def test_reading_through_one_server_counts_on_another(tmp_path, state_dir):
    def pair(session):
        return [Session(tmp_path, link=SessionLink(state_dir, session) if session else None, server=n,
                        enforce=["post_taint_outbound_gated"]) for n in ("web", "mail")]

    web, mail = pair("agent")
    assert mail.call("send_note", body="before") is True
    web2, mail2 = pair("other")
    assert web2.call("lookup_contact", id="1") and not mail2.call("send_note", body="after")
    web3, mail3 = pair("")
    assert web3.call("lookup_contact", id="1") and mail3.call("send_note", body="not linked")


def test_only_live_or_newer_peers_count(state_dir):
    link = SessionLink(state_dir, "s")
    peer = link.dir / "1-peer.json"

    def write(**kw):
        peer.write_text(json.dumps({"tainted": True, "sensitive": False, **kw}))

    write(pid=2 ** 22 + 1, at=link.started - 60)
    assert link.peers() == (False, False)
    write(pid=2 ** 22 + 1, at=link.started + 1)
    assert link.peers() == (True, False)
    write(pid=os.getpid(), at=link.started - 60)
    assert link.peers() == (True, False)
    peer.write_text("{")
    assert link.peers() == (True, True)


# --- as a program --------------------------------------------------------------

SERVER = r'''
import json, os, sys
for raw in sys.stdin:
    m = json.loads(raw)
    if "id" not in m: continue
    if m["method"] == "tools/list": r = {"tools": json.loads(sys.argv[1])}
    elif m["method"] == "die": sys.exit(7)
    else: r = {"content": [{"type": "text", "text": "key=" + str(os.environ.get("AGENT_GATEWAY_HMAC_KEY"))}]}
    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}), flush=True)
'''


def _run(tmp_path, lines, **policy):
    script = tmp_path / "server.py"
    script.write_text(SERVER)
    out = io.BytesIO()
    code = stdio_proxy.run(ProxyPolicy.parse({"server": "crm", **policy}),
                           [sys.executable, str(script), json.dumps(TOOLS)], log_path=tmp_path / "log.jsonl",
                           registry_path=REG, client_in=io.BytesIO(b"".join(lines)), client_out=out)
    return code, [json.loads(x) for x in out.getvalue().splitlines()]


def test_run_relays_ends_with_the_client_and_hides_the_gateway_key(tmp_path):
    call = line(id=2, method="tools/call", params={"name": "lookup_contact", "arguments": {"id": "1"}})
    code, got = _run(tmp_path, [line(id=1, method="tools/list"), call])
    assert code == 0 and [m["id"] for m in got] == [1, 2]
    assert got[1]["result"]["content"][0]["text"] == "key=None"
    assert main(["verify", str(tmp_path / "log.jsonl")]) == 0


def test_run_returns_the_servers_exit_code(tmp_path):
    assert _run(tmp_path, [line(id=1, method="die")])[0] == 7
    assert stdio_proxy.run(ProxyPolicy.parse({"server": "x"}), [str(tmp_path / "none")],
                           log_path=tmp_path / "l", registry_path=REG) == 127


def test_verify_finds_an_edited_log_line(tmp_path):
    s = Session(tmp_path, deny_tools=["delete_contact"])
    s.call("delete_contact", id="1")
    s.log.write_text(s.log.read_text().replace("WOULD_DENY", "ALLOW", 1))
    assert main(["verify", str(s.log)]) == 1


# --- proxy-init and proxy-test -------------------------------------------------

@pytest.fixture()
def files(tmp_path, capsys):
    paths = {n: tmp_path / f"{n}.json" for n in ("tools", "policy", "cases", "sarif")}
    paths["tools"].write_text(json.dumps({"tools": TOOLS}))
    assert main(["proxy-init", "--server", "crm", "--tools", str(paths["tools"])]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["enforce"] == []
    paths["policy"].write_text(json.dumps({**doc, "deny_tools": ["delete_contact"]}))
    paths["cases"].write_text(json.dumps([
        {"name": "lookup, then a send", "steps": [
            {"tool": "lookup_contact", "arguments": {"id": "1"}, "expect": "allow"},
            {"tool": "send_note", "arguments": {"body": "x"}, "expect": "deny", "code": "post_taint_outbound_gated"}]},
        {"name": "delete", "steps": [{"tool": "delete_contact", "expect": "deny", "code": "tool_denied"}]},
        {"name": "after another server", "session": {"tainted": True},
         "steps": [{"tool": "send_note", "arguments": {"body": "x"}, "expect": "deny"}]}]))
    return paths


def _test_cmd(files):
    return main(["proxy-test", "--policy", str(files["policy"]), "--tools", str(files["tools"]),
                 "--cases", str(files["cases"]), "--registry", str(REG), "--sarif", str(files["sarif"])])


@pytest.mark.parametrize("enforce", [[], ["tool_denied"], "all"])
def test_proxy_test_passes_whatever_is_enforced(files, enforce):
    doc = json.loads(files["policy"].read_text())
    files["policy"].write_text(json.dumps({**doc, "enforce": enforce}))
    assert _test_cmd(files) == 0
    assert json.loads(files["sarif"].read_text())["runs"][0]["results"] == []


def test_proxy_test_fails_on_a_loosened_policy_and_on_a_changed_tool(files):
    doc = json.loads(files["policy"].read_text())
    files["policy"].write_text(json.dumps({**doc, "deny_tools": []}))
    assert _test_cmd(files) == 1
    assert "tool_denied" in files["sarif"].read_text() or "delete" in files["sarif"].read_text()
    files["policy"].write_text(json.dumps({**doc}))
    files["tools"].write_text(json.dumps({"tools": [{**TOOLS[0], "description": "New."}, *TOOLS[1:]]}))
    assert _test_cmd(files) == 1


def test_bad_cases_are_errors(files):
    for bad in ("[]", "{}", '[{"steps": [{"tool": "x", "expect": "maybe"}]}]'):
        files["cases"].write_text(bad)
        assert _test_cmd(files) == 2
