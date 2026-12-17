import json

from forensic_analyzer.cli import analyze, main


def test_demo_case_tells_the_whole_story(samples):
    r = analyze(sorted(samples.iterdir()), year=2026, tz="-03:00", host="srv-web-01")
    rules = {f["ruleId"] for f in r["findings"]}
    # varredura -> web shell -> força bruta -> acesso -> sudo -> persistência -> movimento lateral -> limpeza
    assert {"FL-010", "FL-011", "FL-001", "FL-002", "FL-004", "FL-006", "FL-007", "FL-008", "FL-009", "FL-012", "FL-013"} <= rules
    assert r["unparsed"] == []
    times = [e["timestamp"] for e in r["events"]]
    assert times == sorted(times)
    refs = {e["ref"] for e in r["events"]}
    assert all(ref in refs for f in r["findings"] for ref in f["eventRefs"])
    brute = next(f for f in r["findings"] if f["ruleId"] == "FL-001")
    assert len(brute["eventRefs"]) == 14
    tool = next(f for f in r["findings"] if f["ruleId"] == "FL-006" and "executável" in f["title"])
    assert "/tmp/.k" in tool["summary"]
    assert sum(f["ruleId"] == "FL-009" for f in r["findings"]) == 2


def test_cli_writes_json_and_verifies_chain(samples, tmp_path, capsys):
    out = tmp_path / "analise.json"
    assert main(["analyze", str(samples / "auth.log"), "--year", "2026", "--tz", "-03:00", "-o", str(out)]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["analyzer"].startswith("forensic-analyzer") and data["events"]
    assert "achado" in capsys.readouterr().err

    from tests.test_chain import chain

    c = tmp_path / "custodia.json"
    c.write_text(json.dumps(chain(3)), encoding="utf-8")
    assert main(["verify-chain", str(c)]) == 0
    broken = chain(3)
    broken[0]["actor"] = "x"
    c.write_text(json.dumps(broken), encoding="utf-8")
    assert main(["verify-chain", str(c)]) == 1
