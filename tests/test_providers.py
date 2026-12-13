import base64
import hashlib
import hmac
import time

import pytest

from hookshield.providers import PROVIDERS, get_provider, sample_body, standard_key

NOW = 1_718_000_000


def test_github_official_test_vector():
    # https://docs.github.com/webhooks/using-webhooks/validating-webhook-deliveries#testing-the-webhook-payload-validation
    p = get_provider("github")
    h = p.sign("It's a Secret to Everybody", b"Hello, World!")
    assert h["X-Hub-Signature-256"] == "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"


def test_slack_official_test_vector():
    body = (b"token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V&channel_name=foobar"
            b"&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com"
            b"%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c")
    h = get_provider("slack").sign("8f742231b10e8888abcd99yyyzzz85a5", body, ts=1531420618)
    assert h["X-Slack-Signature"] == "v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503"


def test_standard_webhooks_test_vector():
    h = get_provider("svix").sign("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw", b'{"test": 2432232314}', ts=1614265330,
                                  msg_id="msg_p5jXN8AQM9LWM0D4loKWxJek")
    assert h["svix-signature"] == "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="


def test_stripe_matches_manual_spec():
    body = b'{"id":"evt_1"}'
    h = get_provider("stripe").sign("whsec_test", body, ts=NOW)
    expected = hmac.new(b"whsec_test", f"{NOW}.".encode() + body, hashlib.sha256).hexdigest()
    assert h["Stripe-Signature"] == f"t={NOW},v1={expected}"


def test_shopify_is_base64():
    h = get_provider("shopify").sign("s3cret", b"{}")
    assert base64.b64decode(h["X-Shopify-Hmac-Sha256"]) == hmac.new(b"s3cret", b"{}", hashlib.sha256).digest()


def test_twilio_signature_covers_url_and_sorted_params():
    p = get_provider("twilio")
    url = "https://example.com/sms"
    h = p.sign("token", b"To=2&Body=hi", url=url)
    expected = base64.b64encode(hmac.new(b"token", (url + "Bodyhi" + "To2").encode(), hashlib.sha1).digest()).decode()
    assert h["X-Twilio-Signature"] == expected
    with pytest.raises(ValueError):
        p.sign("token", b"a=1")


@pytest.mark.parametrize("name", list(PROVIDERS) + ["generic"])
def test_roundtrip_and_rejections(name):
    p = get_provider(name, prefix="sha256=") if name == "generic" else get_provider(name)
    body = sample_body(name)
    url = "https://hooks.example.com/in"
    now = time.time()
    h = p.sign("whsec_c2VjcmV0LWtleS1mb3ItdGVzdHM=", body, url=url)
    assert p.verify("whsec_c2VjcmV0LWtleS1mb3ItdGVzdHM=", body, h, url=url, now=now) == (True, "valid")
    assert p.verify("whsec_b3RoZXI=", body, h, url=url, now=now)[0] is False
    assert p.verify("whsec_c2VjcmV0LWtleS1mb3ItdGVzdHM=", body + b"x", h, url=url, now=now)[0] is False
    assert p.verify("whsec_c2VjcmV0LWtleS1mb3ItdGVzdHM=", body, {}, url=url, now=now)[1].startswith("missing")
    if p.timestamped:
        old = p.sign("whsec_c2VjcmV0LWtleS1mb3ItdGVzdHM=", body, ts=int(now) - 1000, url=url)
        ok, reason = p.verify("whsec_c2VjcmV0LWtleS1mb3ItdGVzdHM=", body, old, url=url, now=now)
        assert not ok and "tolerance" in reason


def test_mangle_truncates_only_signature():
    p = get_provider("stripe")
    h = p.mangle({"Stripe-Signature": "t=1,v1=abcdef0123456789"}, lambda s: s[:4])
    assert h["Stripe-Signature"] == "t=1,v1=abcd"


def test_standard_key_decoding():
    assert standard_key("whsec_aGVsbG8=") == b"hello"
    assert standard_key("not base64!") == b"not base64!"


def test_unknown_provider():
    with pytest.raises(ValueError):
        get_provider("nope")
