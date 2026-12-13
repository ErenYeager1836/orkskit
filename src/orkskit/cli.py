"""The ``orks`` command line.

orks mint ISSUER [--tag TAG]             mint a key (for testing; real issuers use Issuer.issue)
orks check KEY...                         validate keys offline (exit 1 if any is invalid)
orks scan PATH...                         find checksum-valid ORKS keys in files
orks discover ISSUER                      fetch and validate an issuer's discovery document
orks revoke KEY [--yes]                   ask the key's issuer to quarantine it
orks bridge [REPORT] [--yes]              revoke keys found in a scanner report (or stdin)
orks conformance ISSUER                   run the conformance suite against an issuer
orks serve-demo                           run a local demo issuer (needs uvicorn)

Keys are read from arguments, or from stdin when the argument is ``-``, so they
need not appear in shell history. Revocation is a dry run unless ``--yes``.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from orkskit import SPEC_VERSION, __version__, bridge, conformance, keyformat
from orkskit.reporter import Outcome, Reporter, ReporterError

__all__ = ["main"]

_SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".tox"}
_MAX_FILE_BYTES = 5 * 1024 * 1024


def _keys_from(args: Sequence[str]) -> list[str]:
    out: list[str] = []
    for a in args:
        if a == "-":
            out.extend(line.strip() for line in sys.stdin if line.strip())
        else:
            out.append(a)
    return out


def _iter_files(paths: Sequence[str]) -> list[Path]:
    files: list[Path] = []
    for p in map(Path, paths):
        if p.is_file():
            files.append(p)
            continue
        for root, dirs, names in os.walk(p):
            dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
            files.extend(Path(root) / n for n in sorted(names))
    return files


def _print_outcomes(outcomes: list[Outcome], as_json: bool, out: TextIO) -> None:
    if as_json:
        json.dump([o.to_dict() for o in outcomes], out, indent=2)
        out.write("\n")
        return
    for o in outcomes:
        where = f" ({o.location})" if o.location else ""
        line = f"{o.action.value:22} {o.key_redacted}{where}"
        if o.mode_applied:
            line += f" mode={o.mode_applied}"
        if o.hard_revoke_at:
            line += f" hard_revoke_at={o.hard_revoke_at}"
        if o.detail:
            line += f" - {o.detail}"
        if not o.ok and o.security_contact:
            line += f" [contact {o.security_contact}]"
        out.write(line + "\n")


def _reporter(args: argparse.Namespace) -> Reporter:
    return Reporter(
        reporter_contact=args.contact,
        endpoint_allowlist=args.allow_endpoint_host or (),
        revoke_publishable=args.include_publishable,
    )


def cmd_mint(args: argparse.Namespace) -> int:
    print(keyformat.mint(args.issuer, tag=args.tag, secret_length=args.length).key)
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    bad = 0
    for value in _keys_from(args.keys):
        try:
            k = keyformat.parse(value)
        except keyformat.InvalidKey as exc:
            print(f"invalid  {exc}")
            bad += 1
            continue
        print(f"valid    {k.redacted()} issuer={k.issuer} sha256={k.digest}")
    return 1 if bad else 0


def cmd_scan(args: argparse.Namespace) -> int:
    findings: list[bridge.Finding] = []
    for path in _iter_files(args.paths):
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                continue
            text = path.read_text("utf-8", errors="replace")
        except OSError:
            continue
        findings.extend(bridge.findings_from_text(text, file=str(path)))
    if args.json:
        rows = [
            {
                "file": f.file,
                "line": f.line,
                "issuer": f.key.issuer,
                "key_redacted": f.key.redacted(),
                "key_sha256": f.key.digest,
            }
            for f in findings
        ]
        json.dump(rows, sys.stdout, indent=2)
        print()
    else:
        for f in findings:
            print(f"{f.location}: {f.key.redacted()} (issuer {f.key.issuer})")
    return 1 if findings else 0


def cmd_discover(args: argparse.Namespace) -> int:
    try:
        d = Reporter().discover(keyformat.normalize_issuer(args.issuer))
    except (ReporterError, keyformat.InvalidKey) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    json.dump(d.raw, sys.stdout, indent=2)
    print()
    return 0


def cmd_revoke(args: argparse.Namespace) -> int:
    rep = _reporter(args)
    outcomes = []
    for value in _keys_from(args.keys):
        try:
            outcomes.append(rep.revoke(value, dry_run=not args.yes, evidence_url=args.evidence))
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    _print_outcomes(outcomes, args.json, sys.stdout)
    return 0 if all(o.ok for o in outcomes) else 1


def cmd_bridge(args: argparse.Namespace) -> int:
    raw = sys.stdin.read() if args.report in (None, "-") else Path(args.report).read_text("utf-8")
    findings = bridge.load_findings(raw)
    outcomes = bridge.revoke_all(
        findings, _reporter(args), dry_run=not args.yes, evidence_base=args.evidence_base
    )
    _print_outcomes(outcomes, args.json, sys.stdout)
    if not args.json:
        print(
            f"{len(outcomes)} ORKS key(s); {'revocation requested' if args.yes else 'dry run'}",
            file=sys.stderr,
        )
    return 0 if all(o.ok for o in outcomes) else 1


def cmd_conformance(args: argparse.Namespace) -> int:
    results = conformance.run(
        args.issuer, base_url=args.base_url, local=args.local, mint_path=args.mint_path
    )
    if args.json:
        json.dump(
            [{**r.__dict__, "level": r.level.value, "status": r.status.value} for r in results],
            sys.stdout,
            indent=2,
        )
        print()
    else:
        for r in results:
            print(
                f"{r.status.value.upper():4}  {r.id:3} {r.level.value:6} §{r.section:9} {r.title}"
                + (
                    f"  ({r.detail})"
                    if r.detail and r.status is not conformance.Status.PASS
                    else ""
                )
            )
        failed = [r for r in results if r.status is conformance.Status.FAIL]
        print(
            f"\n{len(results) - len(failed)}/{len(results)} checks passed or skipped "
            f"against ORKS v{SPEC_VERSION}"
        )
    return 0 if conformance.passed(results) else 1


def cmd_serve_demo(args: argparse.Namespace) -> int:  # pragma: no cover - needs uvicorn
    try:
        import uvicorn
    except ImportError:
        print("serve-demo needs uvicorn: pip install uvicorn", file=sys.stderr)
        return 2
    from orkskit.demo import build_app

    uvicorn.run(build_app(args.issuer, args.port, args.delay), host="127.0.0.1", port=args.port)
    return 0


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="orks", description=f"ORKS v{SPEC_VERSION} toolkit")
    p.add_argument("--version", action="version", version=f"orkskit {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("mint", help="mint a key")
    s.add_argument("issuer")
    s.add_argument("--tag")
    s.add_argument("--length", type=int, default=keyformat.RECOMMENDED_SECRET_LENGTH)
    s.set_defaults(func=cmd_mint)

    s = sub.add_parser("check", help="validate keys offline")
    s.add_argument("keys", nargs="+", help="keys, or - to read them from stdin")
    s.set_defaults(func=cmd_check)

    s = sub.add_parser("scan", help="find ORKS keys in files")
    s.add_argument("paths", nargs="+")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("discover", help="fetch an issuer's discovery document")
    s.add_argument("issuer")
    s.set_defaults(func=cmd_discover)

    def reporter_flags(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--yes", action="store_true", help="really send (default: dry run)")
        sp.add_argument("--json", action="store_true")
        sp.add_argument("--contact", help="reporter_contact, e.g. mailto:you@example.org")
        sp.add_argument(
            "--allow-endpoint-host",
            action="append",
            help="trust an endpoint host outside the issuer's domain",
        )
        sp.add_argument(
            "--include-publishable",
            action="store_true",
            help="also revoke keys the issuer declares publishable",
        )

    s = sub.add_parser("revoke", help="ask a key's issuer to quarantine it")
    s.add_argument("keys", nargs="+", help="keys, or - to read them from stdin")
    s.add_argument("--evidence", help="https URL where the key was found")
    reporter_flags(s)
    s.set_defaults(func=cmd_revoke)

    s = sub.add_parser("bridge", help="revoke keys found in a secret scanner's report")
    s.add_argument(
        "report",
        nargs="?",
        help="report file (gitleaks/trufflehog/secret-scanner JSON, or text); default stdin",
    )
    s.add_argument(
        "--evidence-base", help="e.g. https://github.com/org/repo/blob/{commit} for evidence links"
    )
    reporter_flags(s)
    s.set_defaults(func=cmd_bridge)

    s = sub.add_parser("conformance", help="test an issuer against the spec")
    s.add_argument("issuer", help="issuer hostname (ignored with --local)")
    s.add_argument("--base-url")
    s.add_argument("--local", action="store_true", help="plain HTTP to a loopback issuer")
    s.add_argument("--mint-path", help="demo endpoint that mints throwaway keys, e.g. /demo/keys")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_conformance)

    s = sub.add_parser("serve-demo", help="run a local demo issuer")
    s.add_argument("--issuer", default="localhost")
    s.add_argument("--port", type=int, default=8080)
    s.add_argument("--delay", type=int, default=86400, help="quarantine delay in seconds")
    s.set_defaults(func=cmd_serve_demo)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    result: int = args.func(args)
    return result


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
