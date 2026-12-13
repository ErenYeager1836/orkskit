"""Command line behaviour."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from orkskit import cli, keyformat


def run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str]:
    code = cli.main(list(argv))
    return code, capsys.readouterr().out


def test_mint_and_check(capsys: pytest.CaptureFixture[str]) -> None:
    code, out = run(capsys, "mint", "api.example.com", "--tag", "live")
    key = out.strip()
    assert code == 0
    assert keyformat.parse(key).tag == "live"
    code, out = run(capsys, "check", key)
    assert code == 0
    assert out.startswith("valid")
    assert keyformat.parse(key).secret not in out
    corrupted = key[:-1] + ("x" if key[-1] != "x" else "y")
    code, out = run(capsys, "check", corrupted)
    assert code == 1


def test_check_reads_stdin(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    key = keyformat.mint("a.example").key
    monkeypatch.setattr("sys.stdin", io.StringIO(key + "\n"))
    code, _out = run(capsys, "check", "-")
    assert code == 0


def test_scan(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    key = keyformat.mint("a.example").key
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "settings.py").write_text(f"x = 1\nKEY = '{key}'\n")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "packed").write_text(key)
    code, out = run(capsys, "scan", str(tmp_path), "--json")
    rows = json.loads(out)
    assert code == 1
    assert [(Path(r["file"]).name, r["line"]) for r in rows] == [("settings.py", 2)]
    assert keyformat.parse(key).secret not in out


def test_revoke_rejects_invalid_key(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["revoke", "orks_a.example_x_000000"]) == 2


def test_spec_vector_revoke_is_skipped(capsys: pytest.CaptureFixture[str]) -> None:
    vector = next(iter(keyformat.SPEC_TEST_VECTORS))
    code, out = run(capsys, "revoke", vector, "--json")
    assert json.loads(out)[0]["action"] == "skipped_test_vector"
    assert code == 1


def test_bridge_with_no_keys(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    report = tmp_path / "gitleaks.json"
    report.write_text("[]")
    code, _out = run(capsys, "bridge", str(report))
    assert code == 0
