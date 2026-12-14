import json
import os

from conftest import ROOT, SECRET
from hookshield.cli import main
from hookshield.scan import scan_path, scan_text

HANDLERS = os.path.join(ROOT, "examples", "handlers")


def rules_in(fname):
    findings, _ = scan_path(os.path.join(HANDLERS, fname))
    return sorted(f.rule for f in findings)


def test_vulnerable_express():
    assert rules_in("vulnerable_express.js") == ["HS001", "HS002", "HS004", "HS005", "HS006"]


def test_vulnerable_flask():
    assert rules_in("vulnerable_flask.py") == ["HS001", "HS004", "HS007", "HS009"]


def test_stripe_parsed_body():
    assert rules_in("stripe_express.js") == ["HS010"]


def test_unverified_route():
    assert rules_in("unverified_route.py") == ["HS008"]


def test_secure_handlers_are_clean():
    for f in ("secure_express.js", "secure_flask.py", "secure_go.go"):
        assert rules_in(f) == [], f


def test_irrelevant_files_ignored():
    assert scan_text("if (a == b) { return 1 }", "x.js") == []


def test_cli_scan_formats(tmp_path, capsys):
    assert main(["scan", HANDLERS, "--no-color"]) == 1
    out = tmp_path / "r.sarif"
    main(["scan", HANDLERS, "-f", "sarif", "-o", str(out)])
    s = json.loads(out.read_text())
    assert s["version"] == "2.1.0" and len(s["runs"][0]["results"]) >= 10
    assert main(["scan", os.path.join(HANDLERS, "secure_go.go")]) == 0
    capsys.readouterr()


def test_cli_sign_and_verify_roundtrip(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("HOOKSHIELD_SECRET", SECRET)
    assert main(["sign", "github", "--format", "json"]) == 0
    signed = json.loads(capsys.readouterr().out)
    body = tmp_path / "body.json"
    body.write_bytes(signed["body"].encode())
    hdr = tmp_path / "h.json"
    hdr.write_text(json.dumps(signed["headers"]))
    assert main(["verify", "github", "--body", str(body), "--headers-file", str(hdr)]) == 0
    assert "VALID" in capsys.readouterr().out
    body.write_bytes(json.dumps(json.loads(signed["body"]), indent=2).encode())
    assert main(["verify", "github", "--body", str(body), "--headers-file", str(hdr)]) == 1
    assert "re-serialised" in capsys.readouterr().out


def test_cli_curl_output(capsys):
    assert main(["sign", "stripe", "--secret", "whsec_x", "--url", "http://localhost:4242/webhook"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("curl") and "Stripe-Signature: t=" in out


def test_cli_probe_and_send(receiver, capsys):
    url = receiver("secure")
    assert main(["send", "stripe", url, "--secret", SECRET]) == 0
    assert main(["probe", "stripe", receiver("secure"), "--secret", SECRET, "-f", "json"]) == 0
    capsys.readouterr()
    assert main(["probe", "stripe", receiver("vulnerable"), "--secret", SECRET, "--no-color"]) == 1
    assert "Grade: F" in capsys.readouterr().out


def test_cli_refuses_public_targets(capsys):
    assert main(["probe", "stripe", "http://8.8.8.8/webhook", "--secret", "x"]) == 2
    assert "refusing" in capsys.readouterr().err


def test_cli_requires_secret(monkeypatch):
    monkeypatch.delenv("HOOKSHIELD_SECRET", raising=False)
    import pytest
    with pytest.raises(SystemExit):
        main(["sign", "stripe"])


def test_providers_listing(capsys):
    assert main(["providers"]) == 0
    out = capsys.readouterr().out
    assert "stripe" in out and "HS010" in out


def test_scan_missing_path_is_an_error(capsys):
    assert main(["scan", "/definitely/not/here"]) == 2
    assert "path not found" in capsys.readouterr().err


def test_sign_missing_body_file_is_clean_error(capsys):
    assert main(["sign", "github", "--secret", "x", "--body", "nope.json"]) == 2
    assert "cannot read --body" in capsys.readouterr().err
