from forensic_analyzer.chain import GENESIS, event_hash, file_hashes, verify


def base(seq, prev, **kw):
    e = {"seq": seq, "caseId": 7, "evidenceId": None, "action": "observação", "actor": "Perita", "at": f"2026-12-01T10:0{seq}:00Z",
         "details": f"registro {seq}", "prevHash": prev, **kw}
    e["hash"] = event_hash(e)
    return e


def chain(n):
    out, prev = [], GENESIS
    for i in range(1, n + 1):
        out.append(base(i, prev))
        prev = out[-1]["hash"]
    return out


def test_vector_shared_with_the_api():
    # Mesmo vetor de tests/ForensicLab.Tests/ChainTests.cs.
    e = {"seq": 1, "caseId": 7, "evidenceId": 3, "action": "evidência registrada", "actor": "Perita Teste",
         "at": "2026-12-01T10:15:30.123456Z", "details": "E-001 auth.log SHA-256 ba78", "prevHash": GENESIS}
    assert event_hash(e) == "6117d7b04fb5aa766b1c9c3c53bf6fccbd9458a6056eeb91aad7ed2aa1c5bfee"


def test_offset_timestamps_are_normalized():
    a = base(1, GENESIS)
    b = dict(a, at="2026-12-01T07:01:00-03:00")
    assert event_hash(b) == a["hash"]


def test_intact_and_tampered():
    c = chain(4)
    assert verify(c)[0]
    c[1]["details"] = "outro"
    assert verify(c)[:2] == (False, 2)


def test_removed_record():
    c = chain(4)
    del c[2]
    ok, at, msg = verify(c)
    assert not ok and at == 4 and "removido" in msg


def test_file_hashes(tmp_path):
    f = tmp_path / "a"
    f.write_bytes(b"abc")
    h = file_hashes(str(f), chunk=1)
    assert h["sha256"] == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert h["md5"] == "900150983cd24fb0d6963f7d28e17f72" and h["size"] == 3
