"""MCP's own labels in a sensitive result are not part of the secret."""
from __future__ import annotations

import json

import pytest

from agent_gateway.mcp_proxy import CLIENT_TO_SERVER, SERVER_TO_CLIENT, McpWireProxy
from agent_gateway.pep import without_mcp_labels
from tests.conftest import KEY_A

SECRET = "sk-live-9f3ab27c4d8e1056aa73bc91"


def _call(rid, name, arguments):
    return {"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": {"name": name, "arguments": arguments}}


def _after_reading(engine, result):
    core = McpWireProxy(engine, KEY_A, "labels", "core")
    assert core.handle(CLIENT_TO_SERVER, _call(1, "read_internal_secrets", {})).forward
    core.handle(SERVER_TO_CLIENT, {"jsonrpc": "2.0", "id": 1, "result": result})
    return McpWireProxy(engine, KEY_A, "labels", "notes-mcp")


def _text(text):
    return {"resultType": "complete", "content": [{"type": "text", "text": text}], "isError": False}


RESULTS = {
    "plain": _text(SECRET),
    "json_with_short_values": _text(json.dumps({"key": SECRET, "version": "2", "ok": "yes", "n": 1})),
    "embedded_resource": {"content": [{"type": "resource", "resource": {
        "uri": "vault://k", "mimeType": "text/plain", "text": SECRET}}]},
}


@pytest.mark.parametrize("shape", RESULTS)
@pytest.mark.parametrize("query", [
    "context", "text", "plain text/plain file", "complete the resource list", "version 2, item 1: yes"])
def test_ordinary_words_pass_after_a_secret_read(engine, shape, query):
    res = _after_reading(engine, RESULTS[shape]).handle(
        CLIENT_TO_SERVER, _call(2, "lookup_order_status", {"q": query}))
    assert res.decision == "allow", res.detail


@pytest.mark.parametrize("shape", RESULTS)
@pytest.mark.parametrize("arguments", [{"q": SECRET}, {"q": SECRET.encode().hex()}, {"q": "z" * 9000 + SECRET},
                                       {"q": f"context {SECRET[:20]}"}])
def test_the_secret_itself_is_still_refused(engine, shape, arguments):
    vendor = _after_reading(engine, RESULTS[shape])
    assert vendor.handle(CLIENT_TO_SERVER, _call(2, "lookup_order_status", arguments)).decision == "deny"


@pytest.mark.parametrize("result", [
    {"content": [{"type": SECRET, "text": "x"}]},
    {"content": [{"type": "resource", "mimeType": SECRET}]},
    {"type": SECRET},
    {"resultType": SECRET},
    {"resultType": [SECRET]},
    {"content": [{"type": {"a": SECRET}}, {"type": "resource", "resource": [SECRET], "mimeType": [SECRET]}]},
    {"structuredContent": {"type": SECRET, "mimeType": SECRET}},
    {"content": SECRET},
    [SECRET],
    SECRET,
])
def test_a_secret_in_a_label_position_is_still_refused(engine, result):
    vendor = _after_reading(engine, result)
    assert vendor.handle(CLIENT_TO_SERVER, _call(2, "lookup_order_status", {"q": SECRET})).decision == "deny"


def test_only_labels_are_dropped_and_the_input_is_not_changed():
    result = {"resultType": "complete", "type": "text", "content": [
        {"type": "text", "text": "text", "mimeType": "text/plain"}, {"type": "api-key", "text": "x"}, "text"]}
    before = json.dumps(result)
    assert without_mcp_labels(result) == {
        "type": "text", "content": [{"text": "text"}, {"type": "api-key", "text": "x"}, "text"]}
    assert json.dumps(result) == before
