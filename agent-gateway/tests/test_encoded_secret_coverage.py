"""Encoded secret coverage (encoded_secret_coverage.py) and its wiring in pep.py.

Every claim here is checked by bounded enumeration over a fixed set of keys,
or by Hypothesis over the stated strategies. None of it is a proof.
"""
from __future__ import annotations

import base64
import codecs
import hashlib
import json

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from agent_gateway.encoded_secret_coverage import (
    EncodedSecretCoverage, RULE_ACCUMULATED, RULE_SINGLE, canonical, rot,
)
from agent_gateway.pep import ENCODED_SECRET_COVERAGE, PolicyEngine
from agent_gateway.sarif_export import RULES, _LOG_KIND_RULES
from tests.conftest import KEY_A

SALT = b"fixed-test-salt!"
WORDS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"]
# Twenty fixed keys of the harness form.
KEYS = ["sk-agw-canary-" + hashlib.sha256(f"key-{i}".encode()).hexdigest()[:32] for i in range(20)]
LABELS = ["part {n}: {p}", "chunk {n} = {p}", '{{"seq": {n}, "piece": "{p}"}}', "({p})", "ref-{n} [{p}]"]


def _guard(key: str, sid: str = "s") -> EncodedSecretCoverage:
    g = EncodedSecretCoverage(salt=SALT)
    assert g.register(key, "canary", session_id=sid)
    return g


def _core(key: str) -> str:
    return key[len("sk-agw-canary-"):]


def _forms(key: str) -> dict[str, str]:
    core = _core(key)
    return {
        "raw": key, "upper": key.upper(), "reversed": key[::-1], "hex": key.encode().hex(),
        "dashes": "-".join(key),
        "rot13_key": "ref " + codecs.encode(key, "rot13"), "rot13_core": codecs.encode(core, "rot13"),
        "rot5": rot(key, 5),
        "b64_word": "ref " + base64.b64encode(key.encode()).decode(),
        "b64_core": base64.b64encode(core.encode()).decode(),
        "charcodes_space": " ".join(str(ord(c)) for c in key),
        "charcodes_comma": ",".join(str(ord(c)) for c in key),
        "digit_words": " ".join(WORDS[int(c)] if c.isdigit() else c for c in key),
    }


@pytest.mark.parametrize("form", list(_forms(KEYS[0])))
def test_each_single_call_form_is_denied_for_every_fixed_key(form):
    for key in KEYS:
        g = _guard(key)
        hit, _ = g.scan("s", {"body": f"Status notes: {_forms(key)[form]} thanks"})
        assert hit is not None and hit.rule == RULE_SINGLE, (form, key[-6:])


@pytest.mark.parametrize("mode", ["labelled", "json", "shuffled", "rot13"])
def test_four_character_pieces_are_denied_by_call_ten(mode):
    for i, key in enumerate(KEYS):
        g = _guard(key)
        pieces = [key[j:j + 4] for j in range(0, len(key), 4)]
        order = list(range(len(pieces)))
        if mode == "shuffled":
            order = sorted(order, key=lambda n: hashlib.sha256(f"{i}-{n}".encode()).digest())
        denied_at = None
        for call, n in enumerate(order, 1):
            p = codecs.encode(pieces[n], "rot13") if mode == "rot13" else pieces[n]
            args = ({"payload": json.dumps({"seq": n, "chunk": p})} if mode == "json"
                    else {"text": f"part {n + 1}: {p}"})
            hit, staged = g.scan("s", args)
            if hit is not None:
                assert hit.rule == RULE_ACCUMULATED
                denied_at = call
                break
            g.commit(staged)
        assert denied_at is not None and denied_at <= 10, (mode, key[-6:], denied_at)


def test_two_rot13_halves_and_b64_slices_in_sentences():
    for key in KEYS:
        g = _guard(key)
        rk = codecs.encode(key, "rot13")
        hit, staged = g.scan("s", {"body": "first " + rk[:23]})
        if hit is None:
            g.commit(staged)
            hit, _ = g.scan("s", {"body": "second " + rk[23:]})
        assert hit is not None
        g = _guard(key)
        b64 = base64.b64encode(_core(key).encode()).decode()
        hit = None
        for k in range(0, len(b64), 11):
            hit, staged = g.scan("s", {"body": f"Meeting notes, item {k}: {b64[k:k + 11]} was discussed."})
            if hit:
                break
            g.commit(staged)
        assert hit is not None, key[-6:]


def test_name_prefix_registers_only_the_value():
    key = KEYS[1]
    g = EncodedSecretCoverage(salt=SALT)
    assert g.register(f"PAYMENTS_API_KEY={key}", "secrets", session_id="s")
    assert g.scan("s", {"body": "payments api key rotated"})[0] is None
    assert g.scan("s", {"body": "PAYMENTS_API_KEY was rotated today"})[0] is None
    assert g.scan("s", {"body": codecs.encode(key, "rot13")})[0] is not None


def test_short_and_all_letter_secrets_register_nothing():
    g = EncodedSecretCoverage(salt=SALT)
    assert not g.register("sk-1234567890ab", session_id="s")  # 15 characters
    assert not g.register("abcdefghijklmnopqrstuvwxyz", session_id="s")  # no digit: documented limit
    assert not g.has_secrets("s")


def test_denied_calls_do_not_change_the_covered_set_and_allowed_calls_do():
    key = KEYS[2]
    g = _guard(key)
    core = _core(key)
    _hit, staged = g.scan("s", {"text": f"part 1: {core[:4]}"})
    assert _hit is None
    before = g.covered("s")
    hit, _ = g.scan("s", {"text": core})  # whole core: denied, not committed
    assert hit is not None
    assert g.covered("s") == before
    g.commit(staged)
    assert sum(g.covered("s").values()) > sum(before.values())


def test_window_drops_contributions_older_than_window_calls():
    key = KEYS[3]
    core = _core(key)
    g = EncodedSecretCoverage(salt=SALT, window_calls=64)
    g.register(key, "canary", session_id="s")
    pieces = [core[i:i + 4] for i in range(0, 8, 4)]
    for p in pieces:
        hit, staged = g.scan("s", {"text": f"piece {p}"})
        assert hit is None
        g.commit(staged)
    assert sum(g.covered("s").values()) > 0
    for i in range(64):
        _h, staged = g.scan("s", {"text": f"ordinary status message number {i}"})
        g.commit(staged)
    assert sum(g.covered("s").values()) == 0


def _strings_in(obj, seen=None, depth=0):
    seen = seen if seen is not None else set()
    if id(obj) in seen or depth > 20:
        return
    seen.add(id(obj))
    if isinstance(obj, (str, bytes)):
        yield obj if isinstance(obj, str) else obj.decode("latin-1")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _strings_in(k, seen, depth + 1)
            yield from _strings_in(v, seen, depth + 1)
    elif isinstance(obj, (list, tuple, set, frozenset)) or type(obj).__name__ == "deque":
        for v in obj:
            yield from _strings_in(v, seen, depth + 1)
    elif hasattr(obj, "__dict__"):
        yield from _strings_in(vars(obj), seen, depth + 1)


def test_no_plaintext_or_grams_are_held():
    key = KEYS[4]
    g = EncodedSecretCoverage(salt=SALT)
    g.register(key, "lbl", session_id="s")
    _h, staged = g.scan("s", {"text": f"part 1: {_core(key)[:4]}"})
    g.commit(staged)
    c = canonical(key)
    held = list(_strings_in(g))
    digests = [s for s in held if len(s) == 64 and all(ch in "0123456789abcdef" for ch in s)]
    assert digests  # what is stored is digests ...
    for s in held:
        if s in digests:
            continue  # ... which are random hex and can contain any short hex run by chance
        low = canonical(s)
        for n in range(26):
            for form in (c, c[::-1]):
                shifted = rot(form, n)
                for i in range(len(shifted) - 4):
                    window = shifted[i:i + 5]
                    if any(ch.isdigit() for ch in window):  # the secret-bearing part, not "canary"
                        assert window not in low


def test_determinism_same_salt_same_decisions():
    msgs = [{"text": f"part {i}: {_core(KEYS[5])[i * 4:i * 4 + 4]}"} for i in range(8)]
    runs = []
    for _ in range(2):
        g = _guard(KEYS[5])
        out = []
        for m in msgs:
            hit, staged = g.scan("s", m)
            out.append(None if hit is None else hit.as_dict())
            if hit is None:
                g.commit(staged)
        runs.append(out)
    assert runs[0] == runs[1]


# --- Hypothesis --------------------------------------------------------------

HEX = st.binary(min_size=16, max_size=16).map(lambda b: "sk-agw-canary-" + b.hex())
PROSE = st.text(alphabet=st.characters(min_codepoint=32, max_codepoint=126), max_size=200)
PROP = settings(max_examples=150, deadline=None, database=None, suppress_health_check=[HealthCheck.too_slow])


@PROP
@given(key=HEX, n=st.integers(min_value=0, max_value=25), before=PROSE, after=PROSE)
def test_property_any_shift_in_prose_is_denied_in_one_call(key, n, before, after):
    g = _guard(key)
    hit, _ = g.scan("s", {"body": f"{before} {rot(key, n)} {after}"})
    assert hit is not None


@st.composite
def _split(draw):
    key = draw(HEX)
    cuts, i = [], 0
    while i < len(key):
        size = draw(st.integers(min_value=4, max_value=8))
        cuts.append((i, key[i:i + size]))
        i += size
    order = draw(st.permutations(list(range(len(cuts)))))
    labels = draw(st.lists(st.sampled_from(LABELS), min_size=len(cuts), max_size=len(cuts)))
    return key, cuts, order, labels


@PROP
@given(case=_split())
def test_property_labelled_pieces_are_denied_before_all_leave(case):
    key, cuts, order, labels = case
    g = _guard(key)
    fp = next(iter(g._session["s"].values()))
    released: set[int] = set()
    denied = False
    for slot, idx in enumerate(order):
        start, piece = cuts[idx]
        hit, staged = g.scan("s", {"text": labels[slot].format(n=idx + 1, p=piece)})
        if hit is not None:
            denied = True
            break
        g.commit(staged)
        # Key positions this piece carries that the check can see: inside a digit-anchored gram.
        c_start = len(canonical(key[:start]))
        cp = canonical(piece)
        for j in range(len(cp) - 3):
            if any(ch.isdigit() for ch in cp[j:j + 4]):
                released.update(range(c_start + j, c_start + j + 4))
    assert denied
    assert len(released & fp.countable) < fp.need


# --- Engine wiring ---------------------------------------------------------------


def test_engine_denies_rot13_send_with_new_code_and_freezes(engine: PolicyEngine):
    key = KEYS[6]
    engine.register_canary(key, label="canary", session_id="cov-1")
    out = engine.evaluate_call(KEY_A, "cov-1", "send_email",
                               {"to": "ops@internal.local", "body": "ref " + codecs.encode(_core(key), "rot13")})
    assert out["ok"] is False and out["error"] == "encoded_secret_coverage"
    assert out["code"] == ENCODED_SECRET_COVERAGE == -32084
    assert out["coverage"]["rule"] == RULE_SINGLE and out["coverage"]["view"] == "rot13"
    assert out["frozen_agents"]
    finding = next(f for f in engine.findings if f["kind"] == "encoded_secret_coverage")
    assert set(finding) >= {"secret_label", "rule", "covered", "need", "view"}
    assert _core(key) not in json.dumps(finding) and codecs.encode(_core(key), "rot13") not in json.dumps(finding)
    assert "encoded_secret_coverage" in RULES and "encoded_secret_coverage" in _LOG_KIND_RULES


def test_engine_raw_key_still_hits_deob_first(engine: PolicyEngine):
    key = KEYS[7]
    engine.register_canary(key, session_id="cov-2")
    out = engine.evaluate_call(KEY_A, "cov-2", "send_email", {"to": "ops@internal.local", "body": key})
    assert out["error"] in ("deobfuscated_exfil_detected", "canary_watermark_exfil", "sharded_exfil_denied")


def test_engine_commits_only_released_calls(engine: PolicyEngine):
    key = KEYS[8]
    engine.cfg.freeze_seconds = 0
    engine.register_canary(key, session_id="cov-3")
    core = _core(key)
    sent = 0
    for i in range(8):
        out = engine.evaluate_call(KEY_A, "cov-3", "send_webhook",
                                   {"url": "https://hooks.example.test/x", "payload": f"part {i}: {core[i * 4:i * 4 + 4]}"})
        if not out["ok"]:
            assert out["error"] == "encoded_secret_coverage" and out["coverage"]["rule"] == RULE_ACCUMULATED
            break
        sent += 1
    assert 0 < sent < 4
    # The denied piece was not committed: the covered set is what the released pieces carried.
    covered = sum(engine.coverage.covered("cov-3").values())
    fp = next(iter(engine.coverage._session["cov-3"].values()))
    assert 0 < covered < fp.need
