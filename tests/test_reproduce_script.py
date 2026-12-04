"""The one-command reproduction never writes into published runs or a non-empty folder."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import reproduce_final_validation as R  # noqa: E402


@pytest.mark.parametrize("target", ["outputs/final_live", "outputs/final_live/fox", "outputs/phase3/live_fox"])
def test_refuses_published_run_folders(target):
    with pytest.raises(SystemExit, match="published run folder"):
        R.main(["--out", str(ROOT / target), "--networks", "fox"])


def test_refuses_a_non_empty_folder(tmp_path):
    (tmp_path / "something").write_text("x")
    with pytest.raises(SystemExit, match="not empty"):
        R.main(["--out", str(tmp_path), "--networks", "fox"])
