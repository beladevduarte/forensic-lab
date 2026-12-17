"""Verificação independente da cadeia de custódia exportada pela API.

Recalcula cada hash com a mesma serialização do servidor. Serve para quem recebe o
relatório conferir a cadeia sem precisar confiar no Forensic Lab.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime

GENESIS = "0" * 64
SEP = "\x1f"


def _at(value: str) -> str:
    t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    t = (t if t.tzinfo else t.replace(tzinfo=UTC)).astimezone(UTC)
    # O servidor formata com 7 casas (ticks do .NET); o valor gravado tem precisão de microssegundo.
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond:06d}0Z"


def event_hash(e: dict) -> str:
    canonical = SEP.join([
        str(e["seq"]),
        str(e["caseId"]),
        "" if e.get("evidenceId") is None else str(e["evidenceId"]),
        e["action"],
        e["actor"],
        _at(e["at"]),
        e["details"],
        e["prevHash"],
    ])
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify(events: list[dict]) -> tuple[bool, int | None, str]:
    prev = GENESIS
    for i, e in enumerate(sorted(events, key=lambda x: x["seq"]), 1):
        if e["seq"] != i:
            return False, e["seq"], f"sequência pulou de {i - 1} para {e['seq']}: registro removido"
        if e["prevHash"] != prev:
            return False, e["seq"], "o elo com o registro anterior não confere"
        if event_hash(e) != e["hash"]:
            return False, e["seq"], "o conteúdo do registro foi alterado"
        prev = e["hash"]
    return True, None, f"{len(events)} registros íntegros; último hash {prev}"


def file_hashes(path: str, chunk: int = 1 << 20) -> dict[str, str | int]:
    md5, sha1, sha256, size = hashlib.md5(usedforsecurity=False), hashlib.sha1(usedforsecurity=False), hashlib.sha256(), 0
    with open(path, "rb") as f:
        while block := f.read(chunk):
            md5.update(block)
            sha1.update(block)
            sha256.update(block)
            size += len(block)
    return {"size": size, "md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}
