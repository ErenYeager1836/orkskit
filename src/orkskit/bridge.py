"""Turn secret scanner output into ORKS revocation requests.

Works with the JSON output of gitleaks (``--report-format json``), TruffleHog
(``--json``, one object per line) and anything else that emits the raw secret
in JSON or plain text. Scanners that mask secrets in their reports, such as
ErenYeager1836/secret-scanner, call :class:`~orkskit.reporter.Reporter`
directly instead (``secret-scanner --revoke-orks``). Every string in each
finding is searched for checksum-valid ORKS keys, so no scanner needs an ORKS
rule for the bridge to work. File, line and commit are picked up from the
usual field names when present, to build evidence links.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any

from orkskit import keyformat
from orkskit.keyformat import OrksKey
from orkskit.reporter import Outcome, Reporter

__all__ = ["Finding", "findings_from_json", "findings_from_text", "load_findings", "revoke_all"]

_FILE_FIELDS = ("file", "File", "file_path", "path", "filename", "Filename")
_LINE_FIELDS = ("line", "Line", "StartLine", "line_number", "start_line")
_COMMIT_FIELDS = ("commit", "Commit", "commit_hash", "sha")
_MAX_DEPTH = 32


@dataclass(frozen=True)
class Finding:
    key: OrksKey
    file: str | None = None
    line: int | None = None
    commit: str | None = None

    @property
    def location(self) -> str | None:
        if self.file is None:
            return None
        return f"{self.file}:{self.line}" if self.line is not None else self.file

    def evidence_url(self, base: str | None) -> str | None:
        """``base`` like ``https://github.com/org/repo/blob/{commit}``; ``{commit}`` is optional."""
        if not base or self.file is None:
            return None
        url = base.replace("{commit}", self.commit or "HEAD").rstrip("/") + "/" + self.file
        return f"{url}#L{self.line}" if self.line is not None else url


def _strings(value: Any, depth: int = 0) -> Iterator[str]:
    if depth > _MAX_DEPTH:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v, depth + 1)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v, depth + 1)


def _field(value: Any, names: tuple[str, ...], depth: int = 0) -> Any:
    if depth > _MAX_DEPTH:
        return None
    if isinstance(value, dict):
        for name in names:
            if name in value and isinstance(value[name], (str, int)):
                return value[name]
        for v in value.values():
            found = _field(v, names, depth + 1)
            if found is not None:
                return found
    elif isinstance(value, list):
        for v in value:
            found = _field(v, names, depth + 1)
            if found is not None:
                return found
    return None


def _from_object(obj: Any) -> Iterator[Finding]:
    file = _field(obj, _FILE_FIELDS)
    line = _field(obj, _LINE_FIELDS)
    commit = _field(obj, _COMMIT_FIELDS)
    seen: set[str] = set()
    for text in _strings(obj):
        for m in keyformat.find_keys(text):
            if m.key.key in seen:
                continue
            seen.add(m.key.key)
            yield Finding(
                m.key,
                file=str(file) if file is not None else None,
                line=int(line) if isinstance(line, int) or str(line).isdigit() else None,
                commit=str(commit) if commit is not None else None,
            )


def findings_from_json(doc: Any) -> Iterator[Finding]:
    """Findings from a parsed scanner report (a list, a dict with a list, or one object)."""
    if isinstance(doc, dict):
        for name in ("findings", "results", "Findings", "leaks"):
            if isinstance(doc.get(name), list):
                doc = doc[name]
                break
    items = doc if isinstance(doc, list) else [doc]
    for item in items:
        yield from _from_object(item)


def findings_from_text(text: str, file: str | None = None) -> Iterator[Finding]:
    for lineno, line in enumerate(text.splitlines(), start=1):
        for m in keyformat.find_keys(line):
            yield Finding(m.key, file=file, line=lineno if file else None)


def load_findings(raw: str) -> list[Finding]:
    """Parse JSON, JSON lines, or fall back to plain text. Duplicate keys are merged."""
    found: list[Finding] = []
    stripped = raw.strip()
    try:
        found = list(findings_from_json(json.loads(stripped)))
    except ValueError:
        lines = [ln for ln in stripped.splitlines() if ln.strip()]
        try:
            for ln in lines:
                found.extend(findings_from_json(json.loads(ln)))
        except ValueError:
            found = list(findings_from_text(raw))
    unique: dict[str, Finding] = {}
    for f in found:
        unique.setdefault(f.key.key, f)
    return list(unique.values())


def revoke_all(
    findings: Iterable[Finding],
    reporter: Reporter,
    *,
    dry_run: bool = True,
    evidence_base: str | None = None,
) -> list[Outcome]:
    return [
        reporter.revoke(
            f.key,
            dry_run=dry_run,
            evidence_url=f.evidence_url(evidence_base),
            location=f.location,
        )
        for f in findings
    ]
