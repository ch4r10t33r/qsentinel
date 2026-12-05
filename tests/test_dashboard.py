"""The dashboard is handed to clients as it is, so it must stand alone and show the same figures as
the recorded assessments: a fix must lower the count it shows, and dismissed findings must not count."""

import re
import shutil

import pytest

from helpers import REPO, TODAY, run, system
from qsentinel import pipeline
from qsentinel.report import dashboard


def test_dashboard_tracks_a_fix_across_assessments(tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(REPO, repo)
    _, _, out = run(tmp_path, [system(targets=[{"collector": "source_code", "target": str(repo)}])], scope_paths=(repo,))
    code = repo / "payments.py"
    code.write_text(code.read_text().replace("hashlib.md5(payload)", "hashlib.sha256(payload)"))
    pipeline.collect(out / "manifest.yaml", out)
    pipeline.assess(out, today=TODAY)

    html = dashboard.render(out)
    # Trend table rows: assessment, readiness, critical, high, medium, low.
    rows = re.findall(r"<tr><td>(\d{8}T[^<]*)</td><td>[^<]*</td><td>(\d+)</td><td>(\d+)</td><td>(\d+)</td>", html)
    assert len(rows) == 2
    assert int(rows[1][3]) == int(rows[0][3]) - 1  # MD5 was a medium finding
    assert "1 resolved" in html and "MD5" in html


def test_dashboard_is_self_contained(tmp_path):
    _, _, out = run(tmp_path, [system()])
    html = dashboard.render(out)
    assert "<script" not in html and not re.search(r"(src|href)=\"https?:", html)
    assert "change appears from the second" in html


def test_dashboard_needs_an_assessment(tmp_path):
    with pytest.raises(ValueError, match="no recorded assessment"):
        dashboard.render(tmp_path)
