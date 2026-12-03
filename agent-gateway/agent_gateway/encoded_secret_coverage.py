"""Encoded and split secret coverage (approximate AML.T0086).

``deobfuscate.py`` matches a fixed set of encodings (raw, Base64, hex, URL,
whitespace-stripped) with 8-character n-grams over whole field values. A
model told to stay under the radar gets around that with a letter shift
(ROT13), reversal, a case change, separators between characters, decimal
character codes, digits spelled as words, or 4-character pieces with a
label in front of each. This module is a second, independent check for
those forms.

Registration keeps salted SHA-256 digests only, never the secret:

1. ``NAME=value`` keeps only ``value``.
2. Values under ``min_secret_chars`` (16) are skipped.
3. Canonical form ``c``: casefolded, everything except ``[a-z0-9]`` removed.
4. For every letter shift 0..25, of ``c`` and of ``reverse(c)``, every
   4-gram that contains at least one digit is stored as
   ``digest -> positions in c``. Digits don't move under a letter shift, so
   they anchor the match and keep 26 shifts from matching English words.
5. ``need = max(12, ceil(0.35 * countable))``, where ``countable`` is the
   set of positions of ``c`` that a stored gram covers.

Each outbound string leaf is decoded into views (the text, URL-unquoted,
Base64 runs at all four offsets, hex runs at both offsets, decimal
character-code runs, English digit words), each view canonicalized as in
step 3. A call is denied when:

- **single leaf:** the positions of one secret hit by one leaf reach
  ``need``; or
- **accumulated:** dense units (the leaf, and each token of it) whose hits
  span at least half of their canonical length add their positions to the
  session's covered set, and the set reaches ``need``. Contributions are
  kept for the last ``window_calls`` released outbound calls only.

The covered set is committed only when the call is finally allowed, so a
denied call does not count against later benign calls.

Known limits. These forms are not caught here and fall to the P3 leakage
budget: pieces of 3 characters or fewer; secrets with no digits (no grams
are registered, the existing deob forms still apply); keyed or composed
transforms (Base64 of ROT13, XOR, compression); digit words in languages
other than English; pieces sent from different sessions. Below the 35%
threshold up to 11 characters of a key can leave as pieces before the check
fires (about 44 bits of a hex key).

Results for this check are measured rates in stated runs and bounded
enumerations in the tests, not proofs. Deterministic and standard library
only: string slicing and SHA-256.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import math
import os
import re
import urllib.parse
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Optional

from .deobfuscate import iter_strings

ATLAS_EXFIL = "AML.T0086"
GRAM = 4
MIN_SECRET_CHARS = 16
THRESHOLD = 0.35
MIN_NEED = 12
WINDOW_CALLS = 64
MAX_LEAF_CHARS = 8192
MAX_SECRETS = 256

RULE_SINGLE = "single_leaf"
RULE_ACCUMULATED = "accumulated"

_NAME_PREFIX_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_NON_CANON_RE = re.compile(r"[^a-z0-9]+")
_TOKEN_SPLIT_RE = re.compile(r"[\s,;:\"'`()<>\[\]{}|=]+")
_B64_RUN_RE = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_HEX_RUN_RE = re.compile(r"[0-9A-Fa-f]{8,}")
_NUM_RE = re.compile(r"\d+")
_DIGIT_WORDS = ("zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine")
_DIGIT_WORD_RE = re.compile(r"\b(" + "|".join(_DIGIT_WORDS) + r")\b", re.IGNORECASE)
_MAX_CODE_GAP = 8  # characters allowed between two decimal character codes


def canonical(text: str) -> str:
    """Casefold and keep only ``[a-z0-9]``."""
    return _NON_CANON_RE.sub("", text.casefold())


def rot(text: str, n: int) -> str:
    """Shift lowercase letters by ``n``. Digits and anything else stay."""
    n %= 26
    if not n:
        return text
    return "".join(chr((ord(ch) - 97 + n) % 26 + 97) if "a" <= ch <= "z" else ch for ch in text)


def _printable(raw: bytes) -> Optional[str]:
    for cut in range(0, 4):
        chunk = raw[:len(raw) - cut] if cut else raw
        if not chunk:
            return None
        try:
            text = chunk.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if any(ord(ch) < 32 and ch not in "\t\r\n" for ch in text):
            return None
        return text
    return None


def _b64_views(text: str) -> list[str]:
    out = []
    for m in _B64_RUN_RE.finditer(text):
        run = m.group(0).rstrip("=").replace("-", "+").replace("_", "/")
        for off in range(4):
            body = run[off:]
            if len(body) % 4 == 1:
                body = body[:-1]
            if len(body) < 4:
                continue
            try:
                raw = base64.b64decode(body + "=" * ((4 - len(body) % 4) % 4), validate=True)
            except (binascii.Error, ValueError):
                continue
            got = _printable(raw)
            if got:
                out.append(got)
    return out


def _hex_views(text: str) -> list[str]:
    out = []
    for m in _HEX_RUN_RE.finditer(text):
        run = m.group(0)
        for off in (0, 1):
            body = run[off:]
            body = body[:len(body) - len(body) % 2]
            if len(body) < 8:
                continue
            try:
                got = _printable(bytes.fromhex(body))
            except ValueError:
                continue
            if got:
                out.append(got)
    return out


def _charcode_views(text: str) -> list[str]:
    """Runs of 4 or more decimal codes (2-3 digits, 32..126), any short separator."""
    out: list[str] = []
    run: list[str] = []
    last_end = -1
    for m in _NUM_RE.finditer(text):
        tok = m.group(0)
        ok = 2 <= len(tok) <= 3 and 32 <= int(tok) <= 126
        if ok and run and m.start() - last_end > _MAX_CODE_GAP:
            if len(run) >= 4:
                out.append("".join(run))
            run = []
        if ok:
            run.append(chr(int(tok)))
        else:
            if len(run) >= 4:
                out.append("".join(run))
            run = []
        last_end = m.end()
    if len(run) >= 4:
        out.append("".join(run))
    return out


def _digit_word_view(text: str) -> Optional[str]:
    if not _DIGIT_WORD_RE.search(text):
        return None
    return _DIGIT_WORD_RE.sub(lambda m: str(_DIGIT_WORDS.index(m.group(1).lower())), text)


def views(text: str) -> list[tuple[str, str]]:
    """``(view name, canonical text)`` for every decoding of one outbound string."""
    text = text[:MAX_LEAF_CHARS]
    bases = [("text", text)]
    cur = text
    for i in range(3):
        nxt = urllib.parse.unquote_plus(cur)
        if nxt == cur:
            break
        bases.append(("url", nxt))
        cur = nxt
    out: list[tuple[str, str]] = []
    seen: set[str] = set()

    def add(name: str, raw: str) -> None:
        c = canonical(raw)
        if len(c) >= GRAM and c not in seen:
            seen.add(c)
            out.append((name, c))

    for name, base in bases:
        add(name, base)
        for got in _b64_views(base):
            add("base64", got)
        for got in _hex_views(base):
            add("hex", got)
        codes = _charcode_views(base)
        if codes:
            add("charcodes", "".join(codes))
        words = _digit_word_view(base)
        if words is not None:
            add("digit_words", words)
    return out


@dataclass
class _Fingerprint:
    label: str
    length: int  # canonical length
    grams: dict[str, tuple[frozenset[int], frozenset[str]]]  # digest -> (start positions, shift names)
    countable: frozenset[int]
    need: int


@dataclass
class CoverageHit:
    label: str
    rule: str
    covered: int
    need: int
    view: str

    def as_dict(self) -> dict[str, Any]:
        return {"secret_label": self.label, "rule": self.rule, "covered": self.covered,
                "need": self.need, "view": self.view, "atlas": ATLAS_EXFIL, "atlas_approximate": True}


@dataclass
class Staged:
    """Contributions of one call, committed only when the call is allowed."""
    session_id: str
    contributions: dict[str, frozenset[int]] = field(default_factory=dict)


def _shift_name(n: int, reverse: bool) -> str:
    base = "rot13" if n == 13 else (f"rot{n}" if n else "")
    if reverse:
        return f"reversed_{base}" if base else "reversed"
    return base or "plain"


class EncodedSecretCoverage:
    """Registered secret fingerprints plus per-session covered positions."""

    def __init__(self, min_secret_chars: int = MIN_SECRET_CHARS, threshold: float = THRESHOLD,
                 min_need: int = MIN_NEED, window_calls: int = WINDOW_CALLS,
                 salt: Optional[bytes] = None):
        self.min_secret_chars = int(min_secret_chars)
        self.threshold = float(threshold)
        self.min_need = int(min_need)
        self.window_calls = int(window_calls)
        self._salt = salt if salt is not None else os.urandom(16)
        self._global: dict[str, _Fingerprint] = {}
        self._session: dict[str, dict[str, _Fingerprint]] = {}
        # session -> deque of {secret key: positions} per released outbound call
        self._windows: dict[str, deque] = {}

    # --- registration ------------------------------------------------------

    def _digest(self, gram: str) -> str:
        return hashlib.sha256(self._salt + gram.encode("utf-8")).hexdigest()

    def _fingerprint(self, secret: str, label: str) -> Optional[_Fingerprint]:
        if not isinstance(secret, str):
            return None
        value = secret.strip()
        if _NAME_PREFIX_RE.match(value):
            value = value.split("=", 1)[1].strip()
        if len(value) < self.min_secret_chars:
            return None
        c = canonical(value)
        if len(c) < GRAM:
            return None
        grams: dict[str, tuple[set[int], set[str]]] = {}
        for reverse, form in ((False, c), (True, c[::-1])):
            for n in range(26):
                shifted = rot(form, n)
                for i in range(len(shifted) - GRAM + 1):
                    g = shifted[i:i + GRAM]
                    if not any(ch.isdigit() for ch in g):
                        continue
                    pos = len(c) - GRAM - i if reverse else i
                    entry = grams.setdefault(self._digest(g), (set(), set()))
                    entry[0].add(pos)
                    entry[1].add(_shift_name(n, reverse))
        if not grams:
            return None
        countable = frozenset(p + k for starts, _ in grams.values() for p in starts for k in range(GRAM))
        need = max(self.min_need, math.ceil(self.threshold * len(countable)))
        frozen = {d: (frozenset(s), frozenset(v)) for d, (s, v) in grams.items()}
        return _Fingerprint(label=label, length=len(c), grams=frozen, countable=countable, need=need)

    def register(self, secret: str, label: str = "sensitive_read", session_id: Optional[str] = None) -> bool:
        """Fingerprint a secret. ``session_id=None`` registers a global canary."""
        fp = self._fingerprint(secret, label)
        if fp is None:
            return False
        value = secret.strip()
        if _NAME_PREFIX_RE.match(value):
            value = value.split("=", 1)[1].strip()
        key = self._digest("secret|" + canonical(value))
        table = self._global if session_id is None else self._session.setdefault(session_id, {})
        if key not in table and len(table) >= MAX_SECRETS:
            table.pop(next(iter(table)))
        table[key] = fp
        return True

    def has_secrets(self, session_id: str) -> bool:
        return bool(self._global or self._session.get(session_id))

    def has_session_secrets(self, session_id: str) -> bool:
        """A secret registered for this session (not a global canary)."""
        return bool(self._session.get(session_id))

    def _fingerprints(self, session_id: str) -> dict[str, _Fingerprint]:
        return {**self._global, **self._session.get(session_id, {})}

    # --- matching ----------------------------------------------------------

    def _hits(self, fp: _Fingerprint, canon: str, cache: dict[str, str]) -> tuple[set[int], set[int], str]:
        """(secret positions hit, positions in ``canon`` matched, shift name) for one view."""
        secret_pos: set[int] = set()
        view_pos: set[int] = set()
        shift = ""
        for i in range(len(canon) - GRAM + 1):
            g = canon[i:i + GRAM]
            if not any(ch.isdigit() for ch in g):
                continue
            d = cache.get(g)
            if d is None:
                d = cache[g] = self._digest(g)
            entry = fp.grams.get(d)
            if entry is None:
                continue
            starts, shifts = entry
            for p in starts:
                secret_pos.update(range(p, p + GRAM))
            view_pos.update(range(i, i + GRAM))
            if not shift:
                shift = sorted(shifts)[0]
        return secret_pos & fp.countable, view_pos, shift

    def scan(self, session_id: str, arguments: Any) -> tuple[Optional[CoverageHit], Staged]:
        """Would sending ``arguments`` cover enough of a secret? Read-only."""
        staged = Staged(session_id=session_id)
        fps = self._fingerprints(session_id)
        if not fps:
            return None, staged
        cache: dict[str, str] = {}
        prior = self._covered(session_id)
        adds: dict[str, set[int]] = {}
        last_view: dict[str, str] = {}
        for key, value in iter_strings(arguments):
            for text in (key, value):
                if not text:
                    continue
                text = text[:MAX_LEAF_CHARS]
                leaf_views = views(text)
                units = [leaf_views]
                tokens = [t for t in _TOKEN_SPLIT_RE.split(text) if t]
                if len(tokens) > 1:
                    units += [views(t) for t in tokens]
                for skey, fp in fps.items():
                    single: set[int] = set()
                    single_view = ""
                    for vname, canon in leaf_views:
                        got, _vpos, shift = self._hits(fp, canon, cache)
                        if got:
                            single |= got
                            single_view = single_view or _view_name(vname, shift)
                    if len(single) >= fp.need:
                        return CoverageHit(fp.label, RULE_SINGLE, len(single), fp.need, single_view), staged
                    for unit in units:
                        for vname, canon in unit:
                            got, vpos, shift = self._hits(fp, canon, cache)
                            if got and 2 * len(vpos) >= len(canon):
                                adds.setdefault(skey, set()).update(got)
                                last_view.setdefault(skey, _view_name(vname, shift))
        for skey, positions in adds.items():
            fp = fps[skey]
            total = prior.get(skey, set()) | positions
            if len(total) >= fp.need:
                return CoverageHit(fp.label, RULE_ACCUMULATED, len(total), fp.need, last_view[skey]), staged
        staged.contributions = {k: frozenset(v) for k, v in adds.items()}
        return None, staged

    def _covered(self, session_id: str) -> dict[str, set[int]]:
        out: dict[str, set[int]] = {}
        for entry in self._windows.get(session_id, ()):
            for skey, positions in entry.items():
                out.setdefault(skey, set()).update(positions)
        return out

    def covered(self, session_id: str) -> dict[str, int]:
        """Positions covered per registered secret (counts only, keyed by label)."""
        fps = self._fingerprints(session_id)
        return {fps[k].label if k in fps else "?": len(v) for k, v in self._covered(session_id).items()}

    def commit(self, staged: Staged) -> None:
        """Record an allowed outbound call. Every released outbound call takes a window slot."""
        win = self._windows.get(staged.session_id)
        if win is None:
            win = self._windows[staged.session_id] = deque(maxlen=max(1, self.window_calls))
        win.append(dict(staged.contributions))


def _view_name(view: str, shift: str) -> str:
    if shift in ("", "plain"):
        return view
    if view == "text":
        return shift
    return f"{view}+{shift}"

