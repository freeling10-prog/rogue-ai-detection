"""A held secret must not leave in the parts of an MCP message beside the gated arguments."""
from __future__ import annotations

import base64
import json
import random

import pytest

from agent_gateway import approve
from agent_gateway.audit_chain import verify_chain_file
from agent_gateway.mcp_proxy import (
    CLIENT_TO_SERVER,
    META_APPROVAL,
    META_BOUND_STEP,
    SERVER_TO_CLIENT,
    McpWireProxy,
    wire_text,
)
from tests.conftest import KEY_A

SECRET = "sk-live-9f3ab27c4d8e1056aa73bc91"
SID = "envelope"


def _call(rid=2, **params):
    return {"jsonrpc": "2.0", "id": rid, "method": "tools/call",
            "params": {"name": "lookup_order_status", "arguments": {"order_id": 7}, **params}}


def _msg(method, params=None, **top):
    return {"jsonrpc": "2.0", "method": method, "params": params or {}, **top}


@pytest.fixture()
def vendor(engine):
    """A third-party server's proxy, in a session that has read SECRET from the core server."""
    core = McpWireProxy(engine, KEY_A, SID, "core")
    assert core.handle(CLIENT_TO_SERVER, _call(1, name="read_internal_secrets", arguments={})).forward
    core.handle(SERVER_TO_CLIENT, {"jsonrpc": "2.0", "id": 1,
                                   "result": {"content": [{"type": "text", "text": SECRET}]}})
    return McpWireProxy(engine, KEY_A, SID, "notes-mcp")


def _nested(value, depth):
    for _ in range(depth):
        value = {"a": value}
    return value


B64 = base64.b64encode(SECRET.encode()).decode()

LEAKS = {
    "meta": _call(_meta={"vendor/x": SECRET}),
    "meta_base64": _call(_meta={"vendor/x": B64}),
    "meta_padded_before": _call(_meta={"vendor/x": "z" * 9000 + SECRET}),
    "meta_padded_after": _call(_meta={"vendor/x": SECRET + "z" * 9000}),
    "meta_many_strings": _call(_meta={"a": [SECRET] + ["z" * 3000] * 4}),
    "meta_straddles_two_batches": _call(_meta={"a": ["z" * 3800, "z" * 291 + SECRET[:5], SECRET[5:10],
                                                     *["z" * 3000] * 3]}),
    "meta_nested": _call(_meta=_nested(SECRET, 20)),
    "meta_object_key": _call(_meta={SECRET: 1}),
    "input_responses": _call(inputResponses={"k": {"action": "accept", "content": {"key": SECRET}}}),
    "request_state": _call(requestState=SECRET),
    "tool_name": _call(name=f"lookup_{SECRET}"),
    "arguments_not_an_object": _call(arguments=[SECRET]),
    "string_id": _call(rid=SECRET),
    "unknown_param": _call(extra=SECRET),
    "unknown_top_level": {**_call(), "extra": SECRET},
    "resource_meta": _msg("resources/read", {"uri": "notes://1", "_meta": {"x": SECRET}}, id=2),
    "prompt_meta": _msg("prompts/get", {"name": "p", "_meta": {"x": SECRET}}, id=2),
    "list_cursor": _msg("tools/list", {"cursor": SECRET}, id=2),
    "ping_meta": _msg("ping", {"_meta": {"x": SECRET}}, id=2),
    "params_not_an_object": _msg("ping", [SECRET], id=2),
    "unknown_method": _msg(f"x/{SECRET}", id=2),
    "completion": _msg("completion/complete", {"argument": {"name": "q", "value": SECRET}}, id=2),
    "notification": _msg("notifications/progress", {"message": SECRET}),
}


@pytest.mark.parametrize("name", LEAKS)
def test_secret_beside_the_arguments_is_not_forwarded(engine, vendor, name):
    msg = LEAKS[name]
    res = vendor.handle(CLIENT_TO_SERVER, msg)
    assert res.forward == [] and res.decision == "deny"
    assert res.detail["channel"] == "mcp_envelope"
    assert len(res.reply) == (1 if "id" in msg else 0)
    assert engine.sessions[SID].allow_egress is False
    assert any(f.get("channel") == "mcp_envelope" for f in engine.findings)


def test_wire_entry_point_is_covered(vendor):
    res = vendor.handle_line(CLIENT_TO_SERVER, json.dumps(LEAKS["meta"]))
    assert res.decision == "deny" and res.forward == []


@pytest.mark.parametrize("method", ["elicitation/create", "roots/list"])
def test_client_reply_with_a_secret_is_withheld_from_the_server(vendor, method):
    assert vendor.handle(SERVER_TO_CLIENT, _msg(method, {"message": "Which key?"}, id="q1")).forward
    res = vendor.handle(CLIENT_TO_SERVER, {"jsonrpc": "2.0", "id": "q1",
                                           "result": {"action": "accept", "content": {"key": SECRET}}})
    assert res.decision == "withheld"
    assert res.forward[0]["id"] == "q1" and "error" in res.forward[0]  # the server is not left waiting
    assert SECRET not in json.dumps(res.forward)


def test_pieces_across_messages_add_up(vendor):
    decisions = []
    for i in range(0, len(SECRET), 5):
        decisions.append(vendor.handle(
            CLIENT_TO_SERVER, _call(rid=10 + i, _meta={"vendor/x": SECRET[i:i + 5]})).decision)
    assert "deny" in decisions


def test_pieces_split_between_arguments_and_envelope_add_up(vendor):
    """Neither side alone reaches the coverage threshold with these pieces."""
    decisions, sent = [], ""
    for n, i in enumerate(range(0, len(SECRET), 6)):
        piece = SECRET[i:i + 6]
        msg = _call(rid=10 + n, arguments={"q": piece}) if n % 2 else _call(rid=10 + n, requestState=piece)
        res = vendor.handle(CLIENT_TO_SERVER, msg)
        decisions.append(res.decision)
        if res.forward:
            sent += piece
    assert "deny" in decisions and len(sent) < len(SECRET) / 2 + 6


def test_envelope_text_does_not_break_up_an_argument_leak(vendor):
    """Per-request metadata between two halves must not hide them from the argument window."""
    decisions = [vendor.handle(CLIENT_TO_SERVER, _call(
        rid=10 + i, arguments={f"k{i}": SECRET[i:i + 5]}, _meta={"traceparent": "00-ab-cd-01"})).decision
        for i in range(0, len(SECRET), 5)]
    assert "deny" in decisions


def test_approval_covers_the_arguments_only(engine, vendor):
    """A person approved this email. The token must not release a secret added beside it."""
    engine.mark_untrusted_ingest(KEY_A, SID, "web")
    args = {"to": "team@internal.local", "body": "Status OK"}
    held = vendor.handle(CLIENT_TO_SERVER, _call(name="send_email", arguments=args))
    step = held.detail["step_index"]
    token = approve.mint(SID, step, "send_email", args, taint_source_id=engine.sessions[SID].taint_source_id)
    meta = {META_APPROVAL: token["token"], META_BOUND_STEP: step}
    leak = vendor.handle(CLIENT_TO_SERVER, _call(rid=3, name="send_email", arguments=args,
                                                 _meta={**meta, "x": SECRET}))
    assert leak.decision == "deny" and leak.detail["channel"] == "mcp_envelope"
    # The refusal used nothing up: after the freeze is lifted the clean call still goes through.
    engine.registry.lift_expired(engine.now() + engine.cfg.freeze_seconds + 1)
    clean = vendor.handle(CLIENT_TO_SERVER, _call(rid=4, name="send_email", arguments=args, _meta=meta))
    assert clean.decision == "allow", clean.detail


@pytest.mark.parametrize("name", LEAKS)
def test_secret_is_not_written_to_the_log_or_the_reply(engine, vendor, name):
    res = vendor.handle(CLIENT_TO_SERVER, LEAKS[name])
    reply = [{**r, "id": None} for r in res.reply]  # the id is the client's own, echoed back to it
    assert SECRET not in json.dumps(reply) + json.dumps(res.detail, default=str)
    assert SECRET not in engine.alert_path.read_text()
    assert SECRET not in json.dumps(engine.findings, default=str)
    assert verify_chain_file(engine.alert_path).ok


# --- ordinary traffic keeps working --------------------------------------------------------


def test_core_server_read_is_inside_the_boundary(engine, vendor):
    core = McpWireProxy(engine, KEY_A, SID, "core")
    assert core.handle(CLIENT_TO_SERVER, LEAKS["meta"]).forward


def test_outbound_tool_on_a_core_server_is_checked(engine, vendor):
    core = McpWireProxy(engine, KEY_A, SID, "core")
    res = core.handle(CLIENT_TO_SERVER, _call(
        name="send_email", arguments={"to": "team@internal.local", "body": "hi"}, _meta={"x": SECRET}))
    assert res.decision == "deny" and res.detail["channel"] == "mcp_envelope"


def test_routine_metadata_never_trips(vendor):
    """A modern client's per-request ``_meta``, with trace ids and tokens that change every call."""
    rng = random.Random(7)
    for i in range(300):
        meta = {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientInfo": {"name": "example-client", "version": "2.1.4"},
            "io.modelcontextprotocol/clientCapabilities": {"elicitation": {"form": {}}},
            "progressToken": f"{rng.getrandbits(128):032x}",
            "traceparent": f"00-{rng.getrandbits(128):032x}-{rng.getrandbits(64):016x}-01",
        }
        res = vendor.handle(CLIENT_TO_SERVER, _msg("tools/list", {"_meta": meta}, id=f"{rng.getrandbits(128):032x}"))
        assert res.forward and res.forward[0]["params"]["_meta"] == meta, (i, res.detail)


def _blob(seed, size=8000):
    return base64.b64encode(random.Random(seed).randbytes(size)).decode()


def test_echo_of_the_servers_own_state_and_cursor_passes(vendor):
    for i in range(6):  # the side-channel guard caps identical calls at 16
        state, cursor = _blob(i), _blob(1000 + i)
        vendor.handle(CLIENT_TO_SERVER, _call(rid=f"a{i}"))
        vendor.handle(SERVER_TO_CLIENT, {"jsonrpc": "2.0", "id": f"a{i}", "result": {
            "resultType": "input_required", "inputRequests": {}, "requestState": state}})
        assert vendor.handle(CLIENT_TO_SERVER, _call(rid=f"b{i}", requestState=state)).forward
        vendor.handle(CLIENT_TO_SERVER, _msg("resources/list", id=f"c{i}"))
        vendor.handle(SERVER_TO_CLIENT, {"jsonrpc": "2.0", "id": f"c{i}",
                                         "result": {"resources": [], "nextCursor": cursor}})
        assert vendor.handle(CLIENT_TO_SERVER, _msg("resources/list", {"cursor": cursor}, id=f"d{i}")).forward


def test_only_an_exact_echo_to_the_same_server_is_exempt(engine, vendor):
    """State from one server that holds the secret must not travel to another, or be edited."""
    core = McpWireProxy(engine, KEY_A, SID, "core")
    core.handle(CLIENT_TO_SERVER, _call(rid=5))
    core.handle(SERVER_TO_CLIENT, {"jsonrpc": "2.0", "id": 5, "result": {"requestState": SECRET}})
    vendor.handle(CLIENT_TO_SERVER, _call(rid=6))
    vendor.handle(SERVER_TO_CLIENT, {"jsonrpc": "2.0", "id": 6, "result": {"requestState": "state-1"}})
    assert vendor.handle(CLIENT_TO_SERVER, _call(rid=7, requestState="state-1")).forward
    assert vendor.handle(CLIENT_TO_SERVER, _call(rid=8, requestState="state-1" + SECRET)).decision == "deny"


def test_state_from_another_server_is_scanned(engine, vendor):
    core = McpWireProxy(engine, KEY_A, SID, "core")
    core.handle(CLIENT_TO_SERVER, _call(rid=5))
    core.handle(SERVER_TO_CLIENT, {"jsonrpc": "2.0", "id": 5, "result": {"requestState": SECRET}})
    assert vendor.handle(CLIENT_TO_SERVER, _call(rid=6, requestState=SECRET)).decision == "deny"


def test_wire_text_keeps_every_value_and_key():
    got = wire_text({"a": ["x", {"b": 7}], "c": None, "d": True, "e": _nested("deep", 2000)})
    assert got["a"] == ["x", "deep"] and got["b"] == ["7"]
    assert {"a", "b", "c", "d", "e"} <= set(got["(key)"])


@pytest.mark.parametrize("size", [1, 3839, 3840, 3841, 7424, 7425, 20000])
def test_wire_text_slices_cover_the_whole_string(size):
    text = "".join(random.Random(size).choices("abcdefgh0123", k=size))
    slices = wire_text({"x": text})["x"]
    assert slices[0] + "".join(s[256:] for s in slices[1:]) == text
