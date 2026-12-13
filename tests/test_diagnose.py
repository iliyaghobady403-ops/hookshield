import json
import time

from hookshield.diagnose import diagnose
from hookshield.providers import get_provider

BODY = b'{"id": "evt_1", "data": {"amount": 4900}}'


def test_valid():
    p = get_provider("stripe")
    assert diagnose(p, "whsec_x", BODY, p.sign("whsec_x", BODY))["valid"]


def test_detects_reserialised_json():
    p = get_provider("github")
    compact = json.dumps(json.loads(BODY), separators=(",", ":")).encode()
    headers = p.sign("s", compact)  # what a buggy receiver hashes vs the raw bytes it received
    res = diagnose(p, "s", BODY, headers)
    assert not res["valid"] and "re-serialised compactly" in res["diagnosis"][0]


def test_detects_trailing_newline_in_secret():
    p = get_provider("slack")
    h = p.sign("abc123", BODY)
    res = diagnose(p, "abc123\n", BODY, h)
    assert "whitespace/newline removed" in res["diagnosis"][0]


def test_detects_stale_timestamp():
    p = get_provider("stripe")
    h = p.sign("k", BODY, ts=int(time.time()) - 7200)
    res = diagnose(p, "k", BODY, h)
    assert "timestamp" in res["reason"] and "replay" in res["diagnosis"][0]


def test_wrong_secret_and_missing_header():
    p = get_provider("shopify")
    assert "wrong secret" in diagnose(p, "a", BODY, p.sign("b", BODY))["diagnosis"][-1]
    assert "no X-Shopify-Hmac-Sha256 header" in diagnose(p, "a", BODY, {})["diagnosis"][0]
