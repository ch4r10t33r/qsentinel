"""The dashboard is handed to clients as it is, so it must stand alone, say whether the report behind it
is signed off, and show the same figures as the recorded assessments: a fix must lower the count it
shows and never appear as a new finding, and dismissed, test-code and no-risk findings must not count."""

import json
import re
import shutil
from html import escape

import pytest
import yaml

from helpers import REPO, TODAY, run, system
from qsentinel import history, pipeline, review
from qsentinel.history import HISTORY
from qsentinel.report import dashboard

HOSTILE = "<img src=x onerror=alert(1)>\"'&"


def _rerun(out):
    pipeline.collect(out / "manifest.yaml", out)
    pipeline.assess(out, today=TODAY)


def _on_copy(tmp_path, **extra):
    repo = tmp_path / "repo"
    shutil.copytree(REPO, repo)
    _, _, out = run(tmp_path, [system(targets=[{"collector": "source_code", "target": str(repo)}], **extra)],
                    scope_paths=(repo,))
    return repo, out


def _trend(html):
    """Trend table rows: (label, readiness, [critical, high, medium, low])."""
    rows = re.findall(r"<tr><td>([^<]*)</td><td>([^<]*)</td>" + r"<td>(\d+)</td>" * 4 + "</tr>", html)
    return [(r[0], r[1], [int(c) for c in r[2:]]) for r in rows]


def _tile(html, name):
    return re.search(rf'<span class="muted">{name}</span><b>([^<]*)</b>', html).group(1)


def _change_section(html):
    return html.split("<h2>Change since")[1].split("<h2>Milestones")[0]


def test_a_fix_lowers_the_count_and_is_not_shown_as_a_new_finding(tmp_path):
    # MD5 -> SHA-256 adds a SHA-256 finding with no quantum risk; beside a chart of findings that need
    # work it would read as "1 new", and the new item would be the fix itself.
    repo, out = _on_copy(tmp_path)
    code = repo / "payments.py"
    code.write_text(code.read_text().replace("hashlib.md5(payload)", "hashlib.sha256(payload)"))
    _rerun(out)
    assert "SHA-256" in {a["algorithm"] for a in json.loads((out / "inventory.json").read_text())}

    html = dashboard.render(out)
    (_, _, before), (_, _, after) = _trend(html)
    assert after == [before[0], before[1], before[2] - 1, before[3]]  # MD5 was medium; nothing else moved
    changes = _change_section(html)
    assert "0 new, 1 resolved" in changes and "MD5" in changes and "SHA-256" not in changes


def test_a_dismissed_finding_stops_counting(tmp_path):
    assets, _, out = run(tmp_path, [system()])
    rsa = next(a for a in assets.values() if a["algorithm"] == "RSA" and a["risk_score"] > 0)
    severe = _tile(dashboard.render(out), "Critical \\+ high")
    review.decide(out, rsa["id"], approved=False, by="Asha Rao", reason="not deployed")
    pipeline.assess(out, today=TODAY)

    html = dashboard.render(out)
    (_, _, before), (_, _, after) = _trend(html)
    column = ["critical", "high", "medium", "low"].index(rsa["priority"])
    assert after[column] == before[column] - 1 and sum(after) == sum(before) - 1
    if rsa["priority"] in ("critical", "high"):
        assert int(_tile(html, "Critical \\+ high")) == int(severe) - 1
    assert "dismissed by a reviewer" in _change_section(html)


def test_findings_in_test_code_do_not_count(tmp_path):
    repo, out = _on_copy(tmp_path)
    (repo / "tests").mkdir()
    (repo / "tests" / "test_keys.py").write_text(
        "import hashlib\nfrom cryptography.hazmat.primitives.asymmetric import rsa\n\n"
        "def test_keys():\n    rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"
        "    hashlib.md5(b'x')\n")
    _rerun(out)
    test_findings = [a for a in json.loads((out / "inventory.json").read_text())
                     if a["non_production"] and a["risk_score"] > 0]
    assert test_findings  # otherwise this test proves nothing

    html = dashboard.render(out)
    (_, _, before), (_, _, after) = _trend(html)
    assert after == before
    assert "0 new" in _change_section(html)


def test_the_readiness_tile_is_the_latest_recorded_score(tmp_path):
    repo, out = _on_copy(tmp_path)
    code = repo / "payments.py"
    code.write_text(code.read_text().replace("hashlib.md5(payload)", "hashlib.sha256(payload)"))
    _rerun(out)
    score = json.loads((out / "run.json").read_text())["readiness_score"]

    html = dashboard.render(out)
    (_, first, _), (_, last, _) = _trend(html)
    assert first != last == str(score)  # the fix moved the score, so the tile must not show the first
    assert _tile(html, "Readiness") == f"{score}/100"


def test_client_supplied_text_is_escaped(tmp_path):
    repo, out = _on_copy(tmp_path, name=HOSTILE)
    manifest = out / "manifest.yaml"
    manifest.write_text(yaml.safe_dump(yaml.safe_load(manifest.read_text()) | {"client_id": HOSTILE}))
    _rerun(out)
    (repo / "x<b>.py").write_text("import hashlib\n\ndef h(p):\n    return hashlib.sha1(p)\n")
    _rerun(out)
    assert json.loads((out / "run.json").read_text())["client_id"] == HOSTILE

    html = dashboard.render(out)
    assert HOSTILE not in html and "<img" not in html and "x<b>.py" not in html
    assert escape(HOSTILE) in html and "x&lt;b&gt;.py" in _change_section(html)


def test_an_unsigned_report_is_marked_draft_and_a_signed_one_issued(tmp_path):
    _, _, out = run(tmp_path, [system()])
    _, waiting = review.pending(out)
    assert waiting and f"DRAFT: not signed off.</b> {len(waiting)} finding(s) await review" in dashboard.render(out)

    for finding in waiting:
        review.decide(out, finding["id"], approved=True, by="Asha Rao")
    for dimension in review.unrated(out):
        review.rate(out, dimension, 1, "Asha Rao", "rated for this test")
    pipeline.assess(out, today=TODAY)
    review.signoff(out, "Asha Rao")
    html = dashboard.render(out)
    assert "DRAFT" not in html and "<b>Issued.</b> Signed off by Asha Rao" in html


def _fake_history(out, runs):
    """Copies of the one recorded snapshot under other names and run times: chart layout without many scans."""
    src = history.runs(out)[0]
    for name, generated in runs:
        dest = out / HISTORY / name
        shutil.copytree(src, dest)
        record = json.loads((dest / "run.json").read_text())
        (dest / "run.json").write_text(json.dumps(record | {"generated": generated}))
    shutil.rmtree(src)


@pytest.mark.parametrize("runs, labels", [
    ([("20261205T100005Z", "2026-12-05T10:00:05+00:00"), ("20261205T100040Z", "2026-12-05T10:00:40+00:00")],
     ["2026-12-05 10:00:05", "2026-12-05 10:00:40"]),
    ([("20261205T100005Z", "2026-12-05T10:00:05+00:00"), ("20261205T100005Z-002", "2026-12-05T10:00:05+00:00")],
     ["2026-12-05 10:00:05", "2026-12-05 10:00:05-002"]),
])
def test_assessments_in_the_same_minute_or_second_are_told_apart(tmp_path, runs, labels):
    _, _, out = run(tmp_path, [system()])
    _fake_history(out, runs)
    html = dashboard.render(out)
    assert [row[0] for row in _trend(html)] == labels  # the table uses the chart's labels
    assert f"since {labels[0]}." in html


def test_axis_labels_never_overlap_and_every_assessment_keeps_its_tooltip(tmp_path):
    _, _, out = run(tmp_path, [system()])
    _fake_history(out, [(f"20261205T10{m:02d}00Z", f"2026-12-05T10:{m:02d}:00+00:00") for m in range(20)])
    html = dashboard.render(out)
    readiness_svg = html.split("<h2>Readiness score</h2>")[1].split("</svg>")[0]
    shown = re.findall(r'<text x="([\d.]+)" y="212" text-anchor="middle">([^<]*)</text>', readiness_svg)
    assert shown[-1][1] == "2026-12-05 10:19"  # the latest is always labelled
    # An 11px label character is at most about 0.6em wide; neighbours need that much room plus a gap.
    xs = [float(x) for x, _ in shown]
    assert all(b - a >= len(shown[0][1]) * 11 * 0.6 for a, b in zip(xs, xs[1:], strict=False))
    assert len(re.findall(r"<title>2026-12-05 10:\d\d: \d+/100</title>", readiness_svg)) == 20
    assert len(_trend(html)) == 20


def test_the_readiness_line_breaks_where_no_score_was_recorded(tmp_path):
    _, _, out = run(tmp_path, [system()])
    _fake_history(out, [(f"2026120{d}T100000Z", f"2026-12-0{d}T10:00:00+00:00") for d in (1, 2, 3)])
    middle = out / HISTORY / "20261202T100000Z" / "run.json"
    record = json.loads(middle.read_text())
    del record["readiness_score"]
    middle.write_text(json.dumps(record))

    path = re.search(r'<path d="([^"]*)" fill="none"', dashboard.render(out)).group(1)
    assert path.count("M") == 2 and "L" not in path


def test_dashboard_is_self_contained(tmp_path):
    _, _, out = run(tmp_path, [system()])
    html = dashboard.render(out)
    assert "<script" not in html and not re.search(r"(src|href)=\"https?:", html)
    assert "change appears from the second" in html


def test_dashboard_needs_an_assessment(tmp_path):
    with pytest.raises(ValueError, match="no recorded assessment"):
        dashboard.render(tmp_path)
