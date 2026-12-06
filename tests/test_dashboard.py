"""The dashboard is handed to clients as it is, so it must stand alone, say whether the report behind it
is signed off, and show the same figures as the recorded assessments: a fix must lower the count it
shows and never appear as a new finding, and dismissed, test-code and no-risk findings must not count."""

import json
import os
import re
import shutil
import subprocess
import sys
from datetime import UTC, datetime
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


def _rows(html):
    return re.findall(r"<tr><td>([^<]*)</td><td>([^<]*)</td>" + r"<td>(\d+)</td>" * 4 + "<td>([^<]*)</td></tr>", html)


def _trend(html):
    """Trend table rows: (label, readiness, [critical, high, medium, low])."""
    return [(r[0], r[1], [int(c) for c in r[2:6]]) for r in _rows(html)]


def _unexamined(html):
    """Trend table's last column: findings not re-examined, with their last known priorities."""
    return [r[6] for r in _rows(html)]


def _tile(html, name):
    return re.search(rf'<span class="muted">{name}</span><b>([^<]*)</b>', html).group(1)


def _dots(html):
    """Fill of each readiness dot, oldest first."""
    svg = html.split("<h2>Readiness score</h2>")[1].split("</svg>")[0]
    return re.findall(r'<circle cx="[\d.]+" cy="[\d.]+" r="5" fill="([^"]+)"', svg)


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
    # A file name is client text too; Windows allows no < or > in one, so there it carries & and ' instead.
    name = "x&b'.py" if os.name == "nt" else "x<b>.py"
    (repo / name).write_text("import hashlib\n\ndef h(p):\n    return hashlib.sha1(p)\n")
    _rerun(out)
    assert json.loads((out / "run.json").read_text())["client_id"] == HOSTILE

    html = dashboard.render(out)
    assert HOSTILE not in html and "<img" not in html and name not in html
    assert escape(HOSTILE) in html and escape(name) in _change_section(html)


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


def _two_systems(tmp_path):
    repos = {}
    for name in ("payments", "ledger"):
        repos[name] = tmp_path / name
        shutil.copytree(REPO, repos[name])
    systems = [system(name=n, targets=[{"collector": "source_code", "target": str(r)}]) for n, r in repos.items()]
    _, _, out = run(tmp_path, systems, scope_paths=tuple(repos.values()))
    return repos, out


def test_a_target_that_was_not_scanned_does_not_lower_the_counts(tmp_path):
    # Half the findings vanishing because one system's scan failed is the false assurance the tool exists
    # to prevent: they stay counted, apart and at their last known priority, until a scan settles them.
    repos, out = _two_systems(tmp_path)
    shutil.rmtree(repos["ledger"])
    _rerun(out)
    assert any(c["system"] == "ledger" and not c["ok"] for c in json.loads((out / "coverage.json").read_text()))

    html = dashboard.render(out)
    (_, _, before), (_, _, after) = _trend(html)
    gone = sum(before) - sum(after)
    assert gone > 0  # ledger's findings are missing from the scan ...
    first, latest = _unexamined(html)
    assert first == "0" and latest.startswith(f"{gone} (")  # ... and carried apart, with their priorities
    assert _tile(html, "Critical \\+ high") == str(before[0] + before[1])
    assert "Coverage gap.</b> " + str(gone) in html and "may be overstated" in html
    assert "0 resolved" in _change_section(html) and f"{gone} not re-examined" in _change_section(html)
    assert _dots(html) == ["var(--line)", "var(--bg)"]  # hollow: the score may be overstated

    code = repos["payments"] / "payments.py"  # a later assessment with ledger still unscanned keeps carrying them
    code.write_text(code.read_text().replace("hashlib.md5(payload)", "hashlib.sha256(payload)"))
    _rerun(out)
    html = dashboard.render(out)
    assert len(_trend(html)) == 3 and _unexamined(html)[-1] == latest
    assert _tile(html, "Critical \\+ high") == str(before[0] + before[1])

    shutil.copytree(REPO, repos["ledger"])  # scanned again: the carried findings are settled, not counted twice
    _rerun(out)
    html = dashboard.render(out)
    assert _trend(html)[-1][2] == [before[0], before[1], before[2] - 1, before[3]]  # only payments' MD5 fix
    assert _unexamined(html)[-1] == "0" and "Coverage gap" not in html
    assert _dots(html)[-1] == "var(--line)"
    # Compared with the assessment before, which still carried ledger's findings: seen again, they are not new.
    assert "need work: 0 new, 0 resolved, 0 not re-examined" in _change_section(html)


def test_a_snapshot_without_coverage_does_not_count_anything_as_fixed(tmp_path):
    repo, out = _on_copy(tmp_path)
    code = repo / "payments.py"
    code.write_text(code.read_text().replace("hashlib.md5(payload)", "hashlib.sha256(payload)"))
    _rerun(out)
    (history.runs(out)[-1] / "coverage.json").unlink()  # as recorded before coverage was kept

    html = dashboard.render(out)
    (_, _, before), (_, _, after) = _trend(html)
    assert after[2] == before[2] - 1 and _unexamined(html)[-1] == "1 (1 medium)"
    assert "0 resolved, 1 not re-examined" in _change_section(html)


def test_change_is_against_the_previous_assessment_not_the_first(tmp_path):
    repo, out = _on_copy(tmp_path)
    code = repo / "payments.py"
    code.write_text(code.read_text().replace("hashlib.md5(payload)", "hashlib.sha256(payload)"))
    _rerun(out)
    code.write_text(code.read_text() + "\n\ndef old_link():\n    return hashlib.sha1(b'x')\n")
    _rerun(out)
    assert len(history.runs(out)) == 3

    changes = _change_section(dashboard.render(out))
    assert "1 new, 0 resolved" in changes and "SHA-1" in changes and "MD5" not in changes


def _sign_off(out):
    _, waiting = review.pending(out)
    for finding in waiting:
        review.decide(out, finding["id"], approved=True, by="Asha Rao")
    for dimension in review.unrated(out):
        review.rate(out, dimension, 1, "Asha Rao", "rated for this test")
    pipeline.assess(out, today=TODAY)
    review.signoff(out, "Asha Rao")


@pytest.mark.parametrize("restored", [("report.md",), ("report.md", "run.json")])
def test_a_restored_issued_report_does_not_vouch_for_later_figures(tmp_path, monkeypatch, restored):
    repo, out = _on_copy(tmp_path)
    _sign_off(out)
    kept = {name: (out / name).read_text() for name in restored}

    class Later(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2030, 1, 1, tzinfo=UTC)

    monkeypatch.setattr(pipeline, "datetime", Later)
    code = repo / "payments.py"
    code.write_text(code.read_text().replace("hashlib.md5(payload)", "hashlib.sha256(payload)"))
    _rerun(out)
    for name, text in kept.items():
        (out / name).write_text(text)
    assert (out / "report.md").read_text().startswith("> **ISSUED**")

    html = dashboard.render(out)
    assert "DRAFT: not signed off." in html and "Issued." not in html


def test_a_draft_reassessed_in_the_signed_off_second_is_not_issued(tmp_path, monkeypatch):
    """Re-assessed in the second it was signed off, report.md says DRAFT again over the same body and run
    time: the page handed to the client must say DRAFT too."""
    class Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2030, 1, 1, tzinfo=UTC)

    monkeypatch.setattr(pipeline, "datetime", Frozen)
    _, out = _on_copy(tmp_path)
    _sign_off(out)
    assert "<b>Issued.</b>" in dashboard.render(out)
    pipeline.assess(out, today=TODAY)
    assert (out / "report.md").read_text().startswith("> **DRAFT**")

    html = dashboard.render(out)
    assert "DRAFT: not signed off." in html and "Issued." not in html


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


def _cli(*argv):
    return subprocess.run([sys.executable, "-m", "qsentinel.cli", "dashboard", *map(str, argv)],
                          capture_output=True, text=True)


def test_the_command_never_overwrites_the_engagement(tmp_path):
    """A dashboard written over report.md or inventory.json destroys the assessment it shows: review,
    signoff and every later dashboard read those files."""
    _, _, out = run(tmp_path, [system()])
    before = {n: (out / n).read_bytes() for n in ("report.md", "inventory.json")}
    os.link(out / "inventory.json", tmp_path / "linked.html")
    for target in (out / "report.md", out / "inventory.json", out / HISTORY / "dash.html", tmp_path / "linked.html"):
        result = _cli(out, "-o", target)
        assert result.returncode == 1 and "engagement's own files" in result.stderr, target
    assert {n: (out / n).read_bytes() for n in before} == before
    assert not (out / HISTORY / "dash.html").exists()

    elsewhere = tmp_path / "dashboard.html"
    assert _cli(out, "-o", elsewhere).returncode == 0 and "<html" in elsewhere.read_text(encoding="utf-8")
