"""Scanner bridge: gitleaks, TruffleHog, generic nested JSON and plain text inputs."""

from __future__ import annotations

import json

from orkskit import bridge, keyformat
from orkskit.reporter import Action, HttpResponse, Reporter

K1 = keyformat.mint("api.example.com").key
K2 = keyformat.mint("keys.vendor.example", tag="live").key
BAD = K1[:-1] + ("0" if K1[-1] != "0" else "1")


def test_gitleaks_report() -> None:
    report = [
        {
            "RuleID": "generic-api-key",
            "Secret": K1,
            "Match": f"KEY={K1}",
            "File": "app/config.py",
            "StartLine": 14,
            "Commit": "abc123",
        },
        {"RuleID": "generic-api-key", "Secret": BAD, "File": "x.py", "StartLine": 1},
    ]
    [f] = bridge.load_findings(json.dumps(report))
    assert (f.key.key, f.file, f.line, f.commit) == (K1, "app/config.py", 14, "abc123")
    assert f.evidence_url("https://github.com/o/r/blob/{commit}") == (
        "https://github.com/o/r/blob/abc123/app/config.py#L14"
    )


def test_trufflehog_json_lines() -> None:
    lines = [
        {
            "DetectorName": "Generic",
            "Raw": K2,
            "SourceMetadata": {
                "Data": {"Git": {"file": "deploy.env", "line": 3, "commit": "def456"}}
            },
        },
        {"DetectorName": "AWS", "Raw": "AKIAIOSFODNN7EXAMPLE"},
    ]
    [f] = bridge.load_findings("\n".join(json.dumps(x) for x in lines))
    assert (f.key.key, f.file, f.line, f.commit) == (K2, "deploy.env", 3, "def456")


def test_nested_report_with_findings_list() -> None:
    report = {
        "scanner": "some-scanner",
        "findings": [
            {
                "rule_id": "high-entropy",
                "file_path": "src/settings.py",
                "line_number": 9,
                "masked_secret": "orks_api…",
                "line_content": f'TOKEN = "secret-token:{K1}"',
            }
        ],
    }
    [f] = bridge.load_findings(json.dumps(report))
    assert (f.key.key, f.file, f.line) == (K1, "src/settings.py", 9)


def test_plain_text_and_dedup() -> None:
    found = bridge.load_findings(f"first {K1}\nagain {K1}\nnot json {{ {K2}")
    assert sorted(f.key.key for f in found) == sorted([K1, K2])
    assert bridge.Finding(found[0].key).evidence_url("https://x") is None


def test_deeply_nested_input_is_bounded() -> None:
    doc: object = K1
    for _ in range(200):
        doc = [doc]
    assert bridge.load_findings(json.dumps(doc)) == []


def test_revoke_all_dry_run() -> None:
    doc = {
        "orks_version": "0.2",
        "issuer": "api.example.com",
        "revocation_endpoint": "https://api.example.com/orks/revoke",
    }

    def transport(method: str, url: str, body: object, headers: object) -> HttpResponse:
        assert method == "GET"
        return HttpResponse(200, json.dumps(doc).encode(), {"content-type": "application/json"})

    findings = bridge.load_findings(json.dumps([{"Secret": K1, "File": "a.py", "StartLine": 2}]))
    [out] = bridge.revoke_all(findings, Reporter(transport=transport, min_interval_per_issuer=0))
    assert out.action is Action.DRY_RUN
    assert out.location == "a.py:2"
