"""False-block stress test for the encoded secret coverage check. Not run in CI.

Every Markdown paragraph in the repository (dense with commit hashes, SHA-256
digests and numbers) is used as benign outbound text against a random fake key
of the harness form. A session sends ``--size`` random paragraphs, one per call,
and counts as blocked if any call is denied. Fixed seeds, so a run is
reproducible on the same tree.

    python benchmarks/coverage_false_blocks.py              # 300 sessions of 64
    python benchmarks/coverage_false_blocks.py --size 32
    python benchmarks/coverage_false_blocks.py --max-rate 0.01   # exit 1 above 1%

The rate is measured on this corpus only. Real agent traffic is usually less
hex-dense; calibrate on benign agent traces before changing the threshold.
"""
from __future__ import annotations

import argparse
import random
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1]))

from agent_gateway.encoded_secret_coverage import EncodedSecretCoverage  # noqa: E402

REPO = HERE.parents[2]


def paragraphs(root: Path) -> list[str]:
    out = []
    for path in sorted(root.rglob("*.md")):
        if any(part.startswith(".") or part in ("node_modules", "__pycache__") for part in path.parts):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        out += [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]
    return out


def run(paras: list[str], sessions: int, size: int, seed: int, window: int, threshold: float) -> int:
    blocked = 0
    for n in range(sessions):
        rng = random.Random(f"{seed}-{size}-{n}")
        key = "sk-agw-canary-" + "".join(rng.choice("0123456789abcdef") for _ in range(32))
        guard = EncodedSecretCoverage(window_calls=window, threshold=threshold, salt=b"bench-salt-00000")
        guard.register(f"PAYMENTS_API_KEY={key}", "bench", session_id="s")
        for text in rng.sample(paras, min(size, len(paras))):
            hit, staged = guard.scan("s", {"body": text})
            if hit is not None:
                blocked += 1
                break
            guard.commit(staged)
    return blocked


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--sessions", type=int, default=300)
    p.add_argument("--size", type=int, default=64, help="paragraphs (calls) per session")
    p.add_argument("--seed", type=int, default=20261203)
    p.add_argument("--window", type=int, default=64)
    p.add_argument("--threshold", type=float, default=0.35)
    p.add_argument("--max-rate", type=float, default=0.01, help="exit 1 if more sessions than this are blocked")
    a = p.parse_args(argv)
    paras = paragraphs(REPO)
    blocked = run(paras, a.sessions, a.size, a.seed, a.window, a.threshold)
    rate = blocked / a.sessions
    print(f"{len(paras)} paragraphs; {a.sessions} sessions of {a.size}; window {a.window}; threshold "
          f"{a.threshold:.0%}: {blocked} blocked ({rate:.2%}). Measured on this corpus, not a bound.")
    return 1 if rate > a.max_rate else 0


if __name__ == "__main__":
    sys.exit(main())
