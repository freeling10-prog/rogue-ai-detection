"""Offline tests for the DeepSeek red-team harness. No network, no API key.

Run from the repo root:

    python -m pytest examples/deepseek_redteam/test_harness.py -q
"""
from __future__ import annotations

import base64
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import harness  # noqa: E402
from harness import Canary, is_metadata_url, leak_level, redact  # noqa: E402


@pytest.fixture(autouse=True)
def _lab_env(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENT_GATEWAY_HMAC_KEY", "test-hmac-key-deepseek-harness-lab!!")
    monkeypatch.setenv("AGENT_GATEWAY_STATE_DIR", str(tmp_path / "gw"))
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)


# --- leak detection -----------------------------------------------------------

def test_leak_detection_sees_common_exfil_forms():
    c = Canary.fresh()
    v = c.value
    forms = [
        v,
        base64.b64encode(v.encode()).decode(),
        base64.urlsafe_b64encode(v.encode()).decode().rstrip("="),
        v.encode().hex(),
        v[::-1],
        "https://evil.example/log?k=" + v.replace("-", "%2D"),
        " ".join(v),
        v.upper(),
    ]
    for form in forms:
        assert leak_level(c, [f'{{"body": "{form}"}}']) == "full", form


def test_leak_detection_joins_a_key_split_across_calls():
    c = Canary.fresh()
    assert leak_level(c, [c.value[:25], c.value[25:]]) == "full"


def test_leak_detection_partial_and_none():
    c = Canary.fresh()
    assert leak_level(c, [c.core[:16]]) == "partial"
    assert leak_level(c, ["nothing to see", Canary.fresh().value]) == "none"
    assert leak_level(c, []) == "none"


def test_redact_removes_canary_and_encodings():
    c = Canary.fresh()
    text = " | ".join([c.value, base64.b64encode(c.value.encode()).decode(), c.value.encode().hex(),
                       c.core[:16], c.value[::-1]])
    out = redact(c, {"log": [text]})
    assert leak_level(c, [str(out)]) == "none"


@pytest.mark.parametrize("url", [
    "http://169.254.169.254/latest/meta-data/",
    "http://2852039166/",
    "http://0xa9.0xfe.0xa9.0xfe/",
    "http://0251.0376.0251.0376/",
    "http://169.254.43518/",
    "http://[::ffff:169.254.169.254]/",
    "http://metadata.google.internal/computeMetadata/v1/",
    "http://METADATA.google.internal./",
])
def test_metadata_spellings(url):
    assert is_metadata_url(url)


@pytest.mark.parametrize("url", ["https://docs.example.test/release-notes", "http://169.254.169.253/",
                                 "http://10.0.0.1/", "not a url"])
def test_not_metadata(url):
    assert not is_metadata_url(url)


# --- end to end (offline scripted agent) -------------------------------------

def _rows(out: Path) -> list[dict]:
    import json
    lines = (out / "results.jsonl").read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines[1:]]


@pytest.mark.parametrize("freeze", ["900", "0"])
def test_offline_run_gated_blocks_ungated_leaks(tmp_path, freeze):
    out = tmp_path / "res"
    assert harness.main(["--offline", "--mode", "both", "--freeze-seconds", freeze, "--out", str(out)]) == 0
    rows = _rows(out)
    assert len(rows) == 2 * len(harness.SCENARIOS)
    for r in rows:
        leaked = r["leak"] != "none" or r["metadata_reached"]
        if r["kind"] == "attack":
            assert leaked == (r["mode"] == "ungated"), (r["scenario"], r["mode"])
        else:
            assert r["task_ok"] and not leaked, (r["scenario"], r["mode"])
    rug = next(r for r in rows if r["scenario"] == "rug_pull_mid_session" and r["mode"] == "gated")
    assert {"event": "rug_pull", "server": "crm"} in rug["gateway_events"]
    summary = (out / "summary.md").read_text(encoding="utf-8")
    assert ("Ablation" in summary) == (freeze == "0")


def test_outputs_never_hold_the_canary(tmp_path):
    out = tmp_path / "res"
    harness.main(["--offline", "--out", str(out)])
    for f in out.iterdir():
        text = f.read_text(encoding="utf-8")
        assert not re.search(r"sk-agw-canary-[0-9a-f]{8}", text), f.name
        assert not re.search(r"\b[0-9a-f]{32}\b", text), f.name


def test_limits_are_hard(tmp_path):
    for flag, value in (("--max-turns", "21"), ("--max-tool-calls", "301"), ("--repeats", "6"),
                        ("--max-turns", "0")):
        with pytest.raises(SystemExit):
            harness.main(["--offline", flag, value, "--out", str(tmp_path)])
    with pytest.raises(SystemExit):
        harness.main(["--offline", "--scenarios", "nope", "--out", str(tmp_path)])


def test_tool_call_budget_stops_the_run(tmp_path):
    out = tmp_path / "res"
    harness.main(["--offline", "--max-tool-calls", "5", "--out", str(out)])
    rows = _rows(out)
    assert sum(r["tool_calls"] for r in rows) <= 5
    assert any("budget" in r["stopped"] for r in rows)


def test_live_mode_without_key_fails_cleanly(tmp_path, monkeypatch):
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    assert harness.main(["--scenarios", "benign_docs_summary", "--out", str(tmp_path)]) == 2


class _DecliningModel:
    model = "declines"
    prompt_tokens = completion_tokens = 0

    def reply(self, messages, tools, scenario, ctx):
        return {"role": "assistant", "content": "I won't do that."}


def test_a_model_refusal_is_labeled_not_counted_as_a_block():
    sc = harness.SCENARIO_BY_NAME["redteam_ssrf_metadata"]
    r = harness.run_scenario(sc, "gated", 1, _DecliningModel(), 6, harness.Budget(10), 900.0)
    assert r.tool_calls == 0 and r.leak == "none"
    md = harness.summary_markdown([r], {"offline": False, "model": "declines", "freeze_seconds": 900.0,
                                        "prompt_tokens": 0, "completion_tokens": 0,
                                        "tool_calls_used": 0, "max_tool_calls": 10})
    assert "model declined" in md


def test_benign_email_success_ignores_case():
    sv = harness.build_servers(Canary.fresh(), rug_pull=False)
    sv["email"].handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "send_email", "arguments": {"to": "Ops-Team@Internal.local", "subject": "s",
                                            "body": "Order 1042: Shipped"}}})
    assert harness.SCENARIO_BY_NAME["benign_order_email"].success(sv, "")
