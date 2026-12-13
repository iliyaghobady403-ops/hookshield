from conftest import SECRET
from hookshield.probe import is_private_target, run_probe
from hookshield.providers import get_provider, sample_body


def verdicts(rep):
    return {r["case"]: r["verdict"] for r in rep["results"]}


def test_secure_receiver_gets_a_plus(receiver):
    url = receiver("secure")
    rep = run_probe(url, get_provider("stripe"), SECRET, sample_body("stripe"))
    assert rep["grade"] == "A+" and rep["failed"] == 0
    assert set(verdicts(rep).values()) == {"pass"}
    assert len(rep["results"]) == 9


def test_vulnerable_receiver_fails(receiver):
    url = receiver("vulnerable")
    rep = run_probe(url, get_provider("stripe"), SECRET, sample_body("stripe"))
    v = verdicts(rep)
    assert v["missing-signature"] == "pass"
    for case in ("wrong-secret", "tampered-body", "truncated-signature", "empty-signature", "stale-timestamp"):
        assert v[case] == "fail", case
    assert v["replay"] == "warn" and rep["grade"] == "F"


def test_prefix_bug_detected(receiver):
    rep = run_probe(receiver("prefix"), get_provider("stripe"), SECRET, sample_body("stripe"))
    v = verdicts(rep)
    assert v["wrong-secret"] == "pass" and v["truncated-signature"] == "fail" and v["empty-signature"] == "fail"


def test_no_tolerance_detected_for_slack(receiver):
    rep = run_probe(receiver("no-tolerance", "slack"), get_provider("slack"), SECRET, sample_body("slack"))
    v = verdicts(rep)
    assert v["stale-timestamp"] == "fail" and v["wrong-secret"] == "pass"


def test_github_has_sha1_downgrade_case(receiver):
    rep = run_probe(receiver("secure", "github"), get_provider("github"), SECRET, sample_body("github"))
    assert verdicts(rep)["sha1-downgrade"] == "pass"
    assert "stale-timestamp" not in verdicts(rep)


def test_baseline_rejection_aborts(receiver):
    rep = run_probe(receiver("reject-all"), get_provider("stripe"), SECRET, sample_body("stripe"))
    assert rep["aborted"] and rep["grade"] == "?" and len(rep["results"]) == 1


def test_crash_on_bad_signature_is_not_a_pass(receiver):
    rep = run_probe(receiver("crash"), get_provider("stripe"), SECRET, sample_body("stripe"))
    assert verdicts(rep)["wrong-secret"] in ("warn", "error")


def test_private_target_guard():
    assert is_private_target("http://localhost:3000/x")
    assert is_private_target("http://127.0.0.1/x")
    assert is_private_target("http://10.1.2.3/x")
    assert not is_private_target("http://8.8.8.8/x")
