"""The command line as users and the release workflow call it."""

import subprocess
import sys

from qsentinel import __version__


def test_version_matches_the_package_so_a_release_reports_its_own_tag():
    """The release workflow refuses a tag that differs from __version__; --version must report that same value."""
    out = subprocess.run([sys.executable, "-m", "qsentinel.cli", "--version"], capture_output=True, text=True)
    assert out.stdout.strip() == f"qsentinel {__version__}"
