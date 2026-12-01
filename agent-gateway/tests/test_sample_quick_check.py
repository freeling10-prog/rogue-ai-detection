"""The public sample Quick Check states what the code produces; keep the two in sync.

The page is ``site/sample-quick-check.html``. Its input is
``site/sample/quick-check/helpdesk-mcp.json`` and its sealed packet is the two
generated files next to that config. From ``agent-gateway/``, regenerate the
packet with::

    python -m agent_gateway.vendor_risk_proof --config ../site/sample/quick-check/helpdesk-mcp.json \\
        --sample --generated-at 2026-12-01T00:00:00Z --out-dir ../site/sample/quick-check
"""
from __future__ import annotations

import json
import re
import tempfile
from html.parser import HTMLParser
from pathlib import Path

from agent_gateway import vendor_risk_proof as V
from agent_gateway.audit_chain import canonical
from agent_gateway.canary_watermark import find_credentials
from agent_gateway.toxic_combinations import analyze

SITE = Path(__file__).resolve().parents[2] / "site"
SAMPLE = SITE / "sample" / "quick-check"
PAGE = SITE / "sample-quick-check.html"
SERVER = "helpdesk-mcp"
# The reviewer's three reclassifications. Every other tool keeps the scanner's class.
REVIEWED = {"search_help_articles": "internal_read", "get_ticket": "external_read", "search_tickets": "external_read"}
REGENERATE = ("python -m agent_gateway.vendor_risk_proof --config ../site/sample/quick-check/helpdesk-mcp.json "
              "--sample --generated-at {when} --out-dir ../site/sample/quick-check")


def _config() -> dict:
    return json.loads((SAMPLE / "helpdesk-mcp.json").read_text(encoding="utf-8"))


def _tools() -> list[dict]:
    return _config()["mcpServers"][SERVER]["tools"]


def _reviewed() -> list[dict]:
    return [dict(t, tool_class=REVIEWED[t["name"]]) if t["name"] in REVIEWED else t for t in _tools()]


def _page() -> str:
    return PAGE.read_text(encoding="utf-8")


def _packet() -> dict:
    return json.loads((SAMPLE / V.ATTESTATION_NAME).read_text(encoding="utf-8"))


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.hrefs: list[str] = []

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name in ("href", "src") and value:
                self.hrefs.append(value)


def test_the_path_counts_on_the_page_are_what_analyze_returns():
    first = analyze({"tools": _tools()}).totals
    reviewed = analyze({"tools": _reviewed()}).totals
    assert (first["sources"], first["sinks"], first["toxic_2hop"], first["toxic_3hop"]) == (3, 6, 54, 108)
    assert (reviewed["sources"], reviewed["sinks"], reviewed["toxic_2hop"], reviewed["toxic_3hop"]) == (3, 5, 45, 90)
    page = _page()
    for n in (54, 108, 45, 90):
        assert f'<td class="n">{n}</td>' in page, n


def test_the_class_table_shows_the_scanner_and_the_reviewed_class():
    first = analyze({"tools": _tools()}).as_dict()["classes"]
    reviewed = analyze({"tools": _reviewed()}).as_dict()["classes"]
    page = _page()
    for name in first:
        row = re.search(rf"<tr[^>]*><td><code>{name}</code></td>.*?</tr>", page, re.S)
        assert row, name
        assert re.findall(r'<td class="cls">([a-z_]+)</td>', row.group(0)) == [first[name], reviewed[name]], name


def test_the_flagged_paths_exist_after_review_and_none_start_at_the_own_data_search():
    paths = {tuple(p["path"]) for p in analyze({"tools": _reviewed()}).paths}
    assert ("get_ticket", "get_integration_token", "send_reply") in paths
    assert ("fetch_attachment", "get_customer", "get_integration_token", "send_reply") in paths
    assert not any(p[0] == "search_help_articles" for p in paths)


def test_the_over_broad_parameters_are_the_unconstrained_sink_channels():
    sinks = analyze({"tools": _reviewed()}).as_dict()["sinks"]
    page = _page()
    table = page[page.index('id="over-broad"'):]
    table = table[:table.index("</table>")]
    assert sorted(re.findall(r"<tr><td><code>([a-z_]+)</code></td>", table)) == sorted(s["tool"] for s in sinks)
    for sink in sinks:
        row = re.search(rf'<tr><td><code>{sink["tool"]}</code></td>.*?<td class="params">(.*?)</td>', table, re.S)
        assert row, sink["tool"]
        assert sorted(re.findall(r"<code>([a-z_]+)</code>", row.group(1))) == sorted(sink["channels"]), sink["tool"]


def test_the_config_as_sent_holds_no_plaintext_credential():
    config = _config()
    assert find_credentials(json.dumps(config)) == []
    assert config["mcpServers"][SERVER]["env"] == {"HELPDESK_API_TOKEN": "<removed by client>"}
    assert "No plaintext token in the config as sent" in _page()


def test_the_committed_packet_is_what_the_generator_writes():
    when = _packet()["body"]["generated_at"]
    generator = V.VendorRiskProofGenerator(_config(), key=V.DEMO_KEY, generated_at=when, sample=True)
    with tempfile.TemporaryDirectory() as tmp:
        generator.write(Path(tmp))
        for name in (V.ATTESTATION_NAME, V.REPORT_NAME):
            assert (SAMPLE / name).read_bytes() == (Path(tmp) / name).read_bytes(), (
                f"site/sample/quick-check/{name} is stale. From agent-gateway/ run: " + REGENERATE.format(when=when))


def test_the_packet_is_a_sample_sealed_with_the_demo_key_over_this_config():
    doc = _packet()
    assert V.verify_attestation(doc, key=V.DEMO_KEY)["ok"]
    body = doc["body"]
    assert body["sample"] is True
    assert "fictional" in body["vendor"]["name"]
    assert body["inputs"]["config_sha256"] == V._sha256(canonical(_config()))
    assert "SAMPLE" in (SAMPLE / V.REPORT_NAME).read_text(encoding="utf-8")


def test_the_page_quotes_the_packet():
    body = _packet()["body"]
    page = _page()
    assert body["schema_pins"]["pin_set_sha256"] in page
    assert body["schema_pins"]["counts"]["first_seen"] == 9 and "9 tools, all first seen" in page
    assert f'{body["sarif_summary"]["results"]} results' in page
    assert body["sarif_summary"]["by_rule"] == {"toxic_combination": 20}
    totals = body["exposure"]["totals"]
    assert (totals["toxic_2hop"], totals["toxic_3hop"], totals["toxic"]) == (54, 108, 162)
    assert "54 two-hop and 108 three-hop" in page and "of 162 untrusted-to-sink paths" in page
    for item in body["summary"]["attention"]:
        assert f"<code>{item['code']}</code>" in page, item["code"]


def test_the_page_is_marked_synthetic_and_its_links_resolve():
    page = _page()
    assert "Synthetic sample" in page and "This is not a client report." in page
    assert "gmail" not in page.lower()
    parser = _Links()
    parser.feed(page)
    mailtos = [h for h in parser.hrefs if h.startswith("mailto:")]
    assert mailtos and all(h.startswith("mailto:alec@room23.net?") for h in mailtos)
    index_ids = set(re.findall(r'id="([^"]+)"', (SITE / "index.html").read_text(encoding="utf-8")))
    for href in parser.hrefs:
        if href.startswith(("mailto:", "http://", "https://")):
            continue
        path, _, fragment = href.partition("#")
        target = SITE / path if path not in ("", "./") else SITE / "index.html"
        assert target.is_file(), href
        if fragment:
            assert target.name == "index.html" and fragment in index_ids, href


def test_the_landing_page_links_the_sample_report_and_its_packet():
    index = (SITE / "index.html").read_text(encoding="utf-8")
    assert index.count('href="./sample-quick-check.html"') == 2
    assert 'href="./sample/quick-check/vendor_risk_report.html"' in index
