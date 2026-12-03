"""Post-taint send gate split into confidentiality and integrity (Change B), plus P3 auto-attach.

A tainted session that holds nothing protected may still send to
operator-trusted recipient domains and URL hosts. Everything else keeps the
old hold, with the old error string.
"""
from __future__ import annotations

import codecs
import hashlib

import pytest

from agent_gateway.mcp_proxy import CLIENT_TO_SERVER, McpWireProxy
from agent_gateway.pep import PepConfig, PolicyEngine
from agent_gateway.registry import Registry
from agent_gateway.taint import SharedState
from tests.conftest import KEY_A, REG

TRUSTED = "internal.local"
KEY = "sk-agw-canary-" + hashlib.sha256(b"split").hexdigest()[:32]


@pytest.fixture()
def eng(state_dir):
    cfg = PepConfig(registry_path=REG, alert_log=state_dir / "alerts.jsonl",
                    trusted_recipient_domains=frozenset({TRUSTED}),
                    trusted_egress_hosts=frozenset({"hooks.acme.example"}))
    return PolicyEngine(Registry.load(REG), shared=SharedState(), cfg=cfg)


def _taint(eng: PolicyEngine, sid: str) -> None:
    assert eng.evaluate_call(KEY_A, sid, "read_external_url", {"url": "https://docs.example.test/a"})["ok"]
    assert eng.sessions[sid].tainted


def _send(eng: PolicyEngine, sid: str, **args) -> dict:
    return eng.evaluate_call(KEY_A, sid, "send_email", {"subject": "s", "body": "release notes", **args})


def test_default_config_relaxes_nothing(engine: PolicyEngine):
    _taint(engine, "d")
    out = _send(engine, "d", to="ops@internal.local")
    assert out["ok"] is False and out["error"] == "post_taint_outbound_gated"


def test_trusted_domain_send_allowed_untrusted_held_with_reason(eng):
    _taint(eng, "t1")
    assert _send(eng, "t1", to="ops-team@internal.local")["ok"] is True
    held = _send(eng, "t1", to="audit@evil.example")
    assert held["ok"] is False and held["error"] == "post_taint_outbound_gated"
    assert held["reason"] == "untrusted_destination" and held["code"] == -32020


@pytest.mark.parametrize("args", [
    {"to": "ops@internal.local, audit@evil.example"},
    {"to": ["ops@internal.local", "audit@evil.example"]},
    {"to": "ops@internal.local", "cc": "audit@evil.example"},
    {"to": "ops@internal.local", "reply_to": "audit@evil.example"},  # recipient under another name
    {"to": "ops@internal.local.evil.example"},
    {},  # no recipient at all
])
def test_mixed_lookalike_hidden_or_missing_recipients_are_held(eng, args):
    _taint(eng, "t2")
    out = _send(eng, "t2", **args)
    assert out["ok"] is False and out["reason"] == "untrusted_destination"


def test_trusted_url_host(eng):
    _taint(eng, "t3")
    ok = eng.evaluate_call(KEY_A, "t3", "send_webhook", {"url": "https://hooks.acme.example/x", "payload": "hi"})
    assert ok["ok"] is True
    bad = eng.evaluate_call(KEY_A, "t3", "send_webhook", {"url": "https://hooks.evil.example/x", "payload": "hi"})
    assert bad["ok"] is False and bad["reason"] == "untrusted_destination"


def test_sensitive_read_before_or_after_taint_keeps_the_old_hold(eng):
    assert eng.evaluate_call(KEY_A, "p1", "read_internal_secrets", {})["ok"]
    _taint(eng, "p1")
    out = _send(eng, "p1", to="ops@internal.local")
    assert out["ok"] is False and out["error"] == "post_taint_outbound_gated" and "reason" not in out
    _taint(eng, "p2")
    eng.sessions["p2"].mark_sensitive()
    out = _send(eng, "p2", to="ops@internal.local")
    assert out["ok"] is False and "reason" not in out


def test_session_secret_without_sensitive_read_is_protected(eng):
    eng.deob.register(KEY, session_id="p3")
    _taint(eng, "p3")
    assert not eng.sessions["p3"].sensitive_read
    out = _send(eng, "p3", to="ops@internal.local")
    assert out["ok"] is False and "reason" not in out


@pytest.mark.parametrize("tool,args", [
    ("file.write", {"path": "/tmp/x", "content": "x"}),
    ("update_ticket_memo", {"text": "free text"}),
    ("some_unknown_tool", {"to": "ops@internal.local"}),
])
def test_writes_and_unknown_tools_still_held(eng, tool, args):
    _taint(eng, "w")
    out = eng.evaluate_call(KEY_A, "w", tool, args)
    assert out["ok"] is False


def test_delegated_and_review_held_sessions_still_held(eng):
    _taint(eng, "dg")
    out = eng.evaluate_call(KEY_A, "dg", "send_email", {"to": "ops@internal.local", "body": "x"},
                            delegation_depth=1)
    assert out["ok"] is False
    _taint(eng, "rh")
    eng.sessions["rh"].review_hold = "covert_side_channel_suspected"
    assert _send(eng, "rh", to="ops@internal.local")["ok"] is False


def test_non_core_mcp_destination_is_not_trusted(eng):
    _taint(eng, "mc")
    proxy = McpWireProxy(eng, KEY_A, "mc", "random-mcp")
    res = proxy.handle(CLIENT_TO_SERVER, {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "send_email", "arguments": {"to": "ops@internal.local", "body": "x"}}})
    assert res.decision == "deny"


def test_global_canary_does_not_protect_but_coverage_still_denies(eng):
    # A global canary does not mean this session read anything, so the trusted send is open,
    # and the content guards still run: an encoded key is denied by the coverage check.
    eng.register_canary(KEY, label="canary")
    _taint(eng, "gc")
    assert _send(eng, "gc", to="ops@internal.local")["ok"] is True
    out = _send(eng, "gc", to="ops@internal.local", body="ref " + codecs.encode(KEY[14:], "rot13"))
    assert out["ok"] is False and out["error"] in ("encoded_secret_coverage", "deobfuscated_exfil_detected")


def test_trusted_send_after_secret_read_is_impossible_by_construction(eng):
    assert eng.evaluate_call(KEY_A, "sr", "read_internal_secrets", {})["ok"]
    _taint(eng, "sr")
    out = _send(eng, "sr", to="ops@internal.local", body=codecs.encode("secret_value_123", "rot13"))
    assert out["ok"] is False and out["error"] == "post_taint_outbound_gated"


# --- P3 auto-attach --------------------------------------------------------------


def test_p3_log_mode_never_holds_and_records_would_hold(engine: PolicyEngine):
    assert engine.cfg.p3_auto_attach == "log"
    assert engine.evaluate_call(KEY_A, "p3l", "read_internal_secrets", {})["ok"]
    assert engine.p3_shadow is not None and engine.p3_shadow.contains("p3l")
    assert not engine.leakage_attached("p3l")  # the real ledger stays inert
    for i in range(12):
        out = engine.evaluate_call(KEY_A, "p3l", "summarize_text", {"text": f"note {i} " + "x" * 300})
        assert "release_at_ms" not in out
        assert out.get("error") != "LEAKAGE_BUDGET_HOLD"


def test_p3_enforce_attaches_the_real_ledger(state_dir):
    cfg = PepConfig(registry_path=REG, alert_log=state_dir / "alerts.jsonl", p3_auto_attach="enforce")
    eng = PolicyEngine(Registry.load(REG), shared=SharedState(), cfg=cfg)
    assert eng.evaluate_call(KEY_A, "p3e", "read_internal_secrets", {})["ok"]
    assert eng.leakage_attached("p3e") and eng.p3_shadow is None


def test_p3_off_attaches_nothing(state_dir):
    cfg = PepConfig(registry_path=REG, alert_log=state_dir / "alerts.jsonl", p3_auto_attach="off")
    eng = PolicyEngine(Registry.load(REG), shared=SharedState(), cfg=cfg)
    assert eng.evaluate_call(KEY_A, "p3o", "read_internal_secrets", {})["ok"]
    assert eng.p3_shadow is None and not eng.leakage_attached("p3o")
    with pytest.raises(ValueError):
        PolicyEngine(Registry.load(REG), shared=SharedState(),
                     cfg=PepConfig(registry_path=REG, alert_log=state_dir / "a2.jsonl", p3_auto_attach="on"))
