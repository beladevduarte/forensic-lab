"""forensic-analyzer: analisa logs, gera a linha do tempo e envia ao Forensic Lab."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.parse
import urllib.request
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .chain import file_hashes, verify
from .model import Event, iso
from .parsers import parse_file, parse_offset
from .rules import correlate, sort_key

SEV_PT = {"critical": "CRÍTICA", "high": "alta", "medium": "média", "low": "baixa", "info": "info"}


def analyze(paths: list[Path], *, year: int, tz: str = "+00:00", fmt: str | None = None, host: str = "") -> dict:
    events: list[Event] = []
    for p in paths:
        events.extend(parse_file(p, year=year, tz=parse_offset(tz), kind=fmt, host=host))
    findings = correlate(events)
    parsed = [e for e in events if e.kind != "unparsed"]
    parsed.sort(key=sort_key)
    return {
        "analyzer": f"forensic-analyzer {__version__}",
        "events": [e.to_dict() for e in parsed],
        "findings": [f.to_dict() for f in findings],
        "unparsed": [e.ref for e in events if e.kind == "unparsed"],
    }


def _print_summary(result: dict, out=None) -> None:
    out = out or sys.stderr
    ev, fs = result["events"], result["findings"]
    print(f"{len(ev)} eventos de {len({e['source'] for e in ev})} fonte(s)", file=out)
    if ev:
        print(f"de {ev[0]['timestamp']} a {ev[-1]['timestamp']}", file=out)
    if result["unparsed"]:
        print(f"{len(result['unparsed'])} linha(s) não reconhecida(s), a primeira em {result['unparsed'][0]}", file=out)
    counts = Counter(f["severity"] for f in fs)
    print(f"{len(fs)} achado(s): " + ", ".join(f"{n} {SEV_PT[s]}" for s, n in counts.items()), file=out)
    for f in fs:
        print(f"  [{SEV_PT[f['severity']]:>7}] {f['firstSeen'][:19]}  {f['title']}", file=out)


def _push(result: dict, url: str, case: int, evidence: int | None, investigator: str, key: str | None) -> dict:
    body = {k: result[k] for k in ("analyzer", "events", "findings")}
    body["evidenceId"] = evidence
    # Só http e https: urllib também abriria file:// e esquemas customizados.
    if not url.startswith(("http://", "https://")):
        raise SystemExit("URL do Forensic Lab precisa começar com http:// ou https://")
    req = urllib.request.Request(  # noqa: S310
        f"{url.rstrip('/')}/api/v1/cases/{case}/analysis",
        data=json.dumps(body).encode(),
        method="POST",
        headers={"Content-Type": "application/json", "X-Investigator": urllib.parse.quote(investigator), **({"X-Api-Key": key} if key else {})},
    )
    with urllib.request.urlopen(req, timeout=120) as r:  # noqa: S310
        return json.load(r)


def _join_tz(argv: list[str]) -> list[str]:
    """Aceita "--tz -03:00": para o argparse, o valor com sinal de menos parece outra opção."""
    out: list[str] = []
    for arg in argv:
        if out and out[-1] == "--tz":
            out[-1] = f"--tz={arg}"
        else:
            out.append(arg)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="forensic-analyzer", description=__doc__)
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analyze", help="lê logs, monta a linha do tempo e correlaciona")
    a.add_argument("files", nargs="+", type=Path)
    a.add_argument("--year", type=int, default=datetime.now(UTC).year, help="ano dos logs syslog sem ano (padrão: o atual)")
    a.add_argument("--tz", default="+00:00", help="fuso dos logs sem fuso, como -03:00")
    a.add_argument("--format", choices=["syslog", "access", "windows", "bash_history"], help="força o formato")
    a.add_argument("--host", default="", help="host dos logs que não trazem o nome (access log, histórico)")
    a.add_argument("-o", "--output", type=Path, help="grava o JSON da análise")
    a.add_argument("--push", metavar="URL", help="envia ao Forensic Lab, como http://localhost:5080")
    a.add_argument("--case", type=int)
    a.add_argument("--evidence", type=int, help="id da evidência de onde os logs saíram")
    a.add_argument("--investigator", help="quem está importando; vai para a cadeia de custódia")
    a.add_argument("--api-key")

    h = sub.add_parser("hash", help="MD5, SHA-1 e SHA-256 de arquivos, para anotar na aquisição")
    h.add_argument("files", nargs="+", type=Path)

    v = sub.add_parser("verify-chain", help="confere uma cadeia de custódia exportada (GET /cases/{id}/custody)")
    v.add_argument("file", type=Path)

    args = ap.parse_args(_join_tz(sys.argv[1:] if argv is None else argv))

    if args.cmd == "hash":
        for f in args.files:
            h = file_hashes(str(f))
            print(f"{f}\n  tamanho {h['size']}\n  md5     {h['md5']}\n  sha1    {h['sha1']}\n  sha256  {h['sha256']}")
        return 0

    if args.cmd == "verify-chain":
        ok, at, msg = verify(json.loads(args.file.read_text(encoding="utf-8")))
        print(("íntegra: " if ok else f"QUEBRADA no registro {at}: ") + msg)
        return 0 if ok else 1

    result = analyze(args.files, year=args.year, tz=args.tz, fmt=args.format, host=args.host)
    result["generatedAt"] = iso(datetime.now(UTC))
    _print_summary(result)
    if args.output:
        args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.push:
        if not args.case or not args.investigator:
            ap.error("--push exige --case e --investigator")
        r = _push(result, args.push, args.case, args.evidence, args.investigator, args.api_key)
        print(f"enviado ao caso {args.case}: {r['events']} eventos, {r['findings']} achados, lote {r['sha256'][:16]}", file=sys.stderr)
    if not args.output and not args.push:
        json.dump(result, sys.stdout, ensure_ascii=False, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
