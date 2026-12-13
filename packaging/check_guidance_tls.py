"""Release smoke check (#128): did a built executable's guidance fetches verify TLS?

Run after ``qsentinel run ... --require-fresh-guidance``, which already fails unless the GitHub releases API was read
and verified. This adds the feeds: one feed may be down, or serve an expired certificate, without blocking a
release, but if every feed failed certificate verification the executable cannot verify anything.

Usage: python packaging/check_guidance_tls.py <engagement>/run.json
"""

from __future__ import annotations

import json
import sys

from qsentinel.intel.refresh import CERT_UNVERIFIED, FRESH, fetch_cause


def problem(run: dict) -> str | None:
    """Why the executable's TLS verification is broken, going by ``run.json``; None if it verified."""
    guidance = run.get("guidance") or {}
    if guidance.get("status") not in FRESH:
        return f"the releases API was not read and verified: {guidance.get('reason')}"
    feeds = guidance.get("feeds") or {}
    if not feeds:
        return "no guidance feed was checked"
    if all(s.startswith("error") and fetch_cause(s) == CERT_UNVERIFIED for s in feeds.values()):
        return "every guidance feed failed TLS certificate verification"
    return None


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as f:
        found = problem(json.load(f))
    print(found or "guidance fetches verified TLS")
    sys.exit(1 if found else 0)
