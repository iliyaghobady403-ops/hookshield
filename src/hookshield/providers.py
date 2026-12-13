"""Spec-compliant webhook signing & verification for popular providers (stdlib only)."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import time
import uuid
from dataclasses import dataclass, field
from urllib.parse import parse_qsl

ALGOS = {"sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha512": hashlib.sha512}


def _hmac(key: bytes, msg: bytes, algo: str = "sha256") -> bytes:
    return hmac.new(key, msg, ALGOS[algo]).digest()


def standard_key(secret: str) -> bytes:
    raw = secret[6:] if secret.startswith("whsec_") else secret
    try:
        return base64.b64decode(raw, validate=True)
    except (ValueError, binascii.Error):
        return raw.encode()


@dataclass
class Provider:
    name: str
    title: str
    sig_header: str
    sig_pattern: str
    ts_header: str | None = None
    id_header: str | None = None
    content_type: str = "application/json"
    needs_url: bool = False
    docs: str = ""
    extra: dict = field(default_factory=dict)

    @property
    def timestamped(self) -> bool:
        return self.name in ("stripe", "slack", "standard", "svix")

    # ---------------------------------------------------------------- signing
    def sign(self, secret: str, body: bytes, ts: int | None = None, msg_id: str | None = None,
             url: str | None = None) -> dict:
        ts = int(time.time()) if ts is None else int(ts)
        msg_id = msg_id or "msg_" + uuid.uuid4().hex[:24]
        n = self.name
        if n == "stripe":
            sig = _hmac(secret.encode(), f"{ts}.".encode() + body).hex()
            return {"Stripe-Signature": f"t={ts},v1={sig}"}
        if n == "github":
            sig = _hmac(secret.encode(), body).hex()
            return {"X-Hub-Signature-256": f"sha256={sig}", "X-GitHub-Event": self.extra.get("event", "push"),
                    "X-GitHub-Delivery": str(uuid.UUID(int=int(hashlib.sha256(msg_id.encode()).hexdigest()[:32], 16)))}
        if n == "slack":
            sig = _hmac(secret.encode(), f"v0:{ts}:".encode() + body).hex()
            return {"X-Slack-Request-Timestamp": str(ts), "X-Slack-Signature": f"v0={sig}"}
        if n == "shopify":
            sig = base64.b64encode(_hmac(secret.encode(), body)).decode()
            return {"X-Shopify-Hmac-Sha256": sig, "X-Shopify-Topic": self.extra.get("event", "orders/create"),
                    "X-Shopify-Webhook-Id": msg_id}
        if n in ("standard", "svix"):
            p = "svix-" if n == "svix" else "webhook-"
            sig = base64.b64encode(_hmac(standard_key(secret), f"{msg_id}.{ts}.".encode() + body)).decode()
            return {p + "id": msg_id, p + "timestamp": str(ts), p + "signature": f"v1,{sig}"}
        if n == "twilio":
            if not url:
                raise ValueError("twilio signatures cover the full URL: pass --url")
            params = sorted(parse_qsl(body.decode(), keep_blank_values=True))
            data = url + "".join(k + v for k, v in params)
            return {"X-Twilio-Signature": base64.b64encode(_hmac(secret.encode(), data.encode(), "sha1")).decode()}
        if n == "generic":
            algo, enc, prefix = self.extra.get("algo", "sha256"), self.extra.get("encoding", "hex"), self.extra.get("prefix", "")
            d = _hmac(secret.encode(), body, algo)
            return {self.sig_header: prefix + (d.hex() if enc == "hex" else base64.b64encode(d).decode())}
        raise ValueError(f"unknown provider {n}")

    # ---------------------------------------------------------------- verification
    def verify(self, secret: str, body: bytes, headers: dict, url: str | None = None, tolerance: int = 300,
               now: float | None = None) -> tuple:
        """Return (ok, reason). Constant-time comparison, timestamp tolerance where the spec defines one."""
        h = {k.lower(): v for k, v in headers.items()}
        now = time.time() if now is None else now
        sig_value = h.get(self.sig_header.lower())
        if sig_value is None:
            return False, f"missing {self.sig_header} header"
        n = self.name
        ts = None
        if n == "stripe":
            parts = dict(p.split("=", 1) for p in sig_value.split(",") if "=" in p)
            ts = parts.get("t")
            cands = [p.split("=", 1)[1] for p in sig_value.split(",") if p.startswith("v1=")]
            if not ts or not cands:
                return False, "Stripe-Signature is missing t= or v1="
            expected = _hmac(secret.encode(), f"{ts}.".encode() + body).hex()
            ok = any(hmac.compare_digest(expected, c) for c in cands)
        elif n == "github":
            ok = hmac.compare_digest("sha256=" + _hmac(secret.encode(), body).hex(), sig_value)
        elif n == "slack":
            ts = h.get("x-slack-request-timestamp")
            if not ts:
                return False, "missing X-Slack-Request-Timestamp header"
            ok = hmac.compare_digest("v0=" + _hmac(secret.encode(), f"v0:{ts}:".encode() + body).hex(), sig_value)
        elif n == "shopify":
            ok = hmac.compare_digest(base64.b64encode(_hmac(secret.encode(), body)).decode(), sig_value)
        elif n in ("standard", "svix"):
            p = "svix-" if n == "svix" else "webhook-"
            msg_id, ts = h.get(p + "id"), h.get(p + "timestamp")
            if not msg_id or not ts:
                return False, f"missing {p}id or {p}timestamp header"
            expected = base64.b64encode(_hmac(standard_key(secret), f"{msg_id}.{ts}.".encode() + body)).decode()
            cands = [s.split(",", 1)[1] for s in sig_value.split() if s.startswith("v1,")]
            ok = any(hmac.compare_digest(expected, c) for c in cands)
        elif n == "twilio":
            if not url:
                return False, "twilio verification needs the exact public URL (--url)"
            expected = self.sign(secret, body, url=url)[self.sig_header]
            ok = hmac.compare_digest(expected, sig_value)
        else:
            expected = self.sign(secret, body)[self.sig_header]
            ok = hmac.compare_digest(expected, sig_value)
        if not ok:
            return False, "signature mismatch"
        if ts is not None:
            try:
                age = now - int(ts)
            except ValueError:
                return False, "timestamp is not an integer"
            if abs(age) > tolerance:
                return False, f"timestamp outside tolerance ({int(age)}s old, tolerance {tolerance}s)"
        return True, "valid"

    def mangle(self, headers: dict, fn) -> dict:
        out = dict(headers)
        val = out[self.sig_header]
        out[self.sig_header] = re.sub(self.sig_pattern, lambda m: m.group(1) + fn(m.group(2)), val, count=1)
        return out


def get_provider(name: str, **generic) -> Provider:
    name = name.lower()
    if name == "generic":
        hdr = generic.get("header") or "X-Signature"
        prefix = generic.get("prefix") or ""
        return Provider("generic", "Generic HMAC", hdr, "(" + re.escape(prefix) + r")(.+)",
                        extra={"algo": generic.get("algo") or "sha256", "encoding": generic.get("encoding") or "hex",
                               "prefix": prefix})
    if name not in PROVIDERS:
        raise ValueError(f"unknown provider '{name}' (choose: {', '.join(PROVIDERS)})")
    p = PROVIDERS[name]
    return Provider(**{**p.__dict__, "extra": dict(p.extra, **{k: v for k, v in generic.items() if k == "event" and v})})


PROVIDERS = {
    "stripe": Provider("stripe", "Stripe", "Stripe-Signature", r"(v1=)([0-9a-f]+)", docs="https://docs.stripe.com/webhooks#verify-manually"),
    "github": Provider("github", "GitHub", "X-Hub-Signature-256", r"(sha256=)([0-9a-f]+)", id_header="X-GitHub-Delivery",
                       docs="https://docs.github.com/webhooks/using-webhooks/validating-webhook-deliveries"),
    "slack": Provider("slack", "Slack", "X-Slack-Signature", r"(v0=)([0-9a-f]+)", ts_header="X-Slack-Request-Timestamp",
                      docs="https://api.slack.com/authentication/verifying-requests-from-slack"),
    "shopify": Provider("shopify", "Shopify", "X-Shopify-Hmac-Sha256", r"()(.+)", id_header="X-Shopify-Webhook-Id",
                        docs="https://shopify.dev/docs/apps/build/webhooks/subscribe/https#step-5-verify-the-webhook"),
    "standard": Provider("standard", "Standard Webhooks", "webhook-signature", r"(v1,)([A-Za-z0-9+/=]+)",
                         ts_header="webhook-timestamp", id_header="webhook-id", docs="https://www.standardwebhooks.com/"),
    "svix": Provider("svix", "Svix (Clerk, Resend, …)", "svix-signature", r"(v1,)([A-Za-z0-9+/=]+)",
                     ts_header="svix-timestamp", id_header="svix-id", docs="https://docs.svix.com/receiving/verifying-payloads/how-manual"),
    "twilio": Provider("twilio", "Twilio", "X-Twilio-Signature", r"()(.+)", content_type="application/x-www-form-urlencoded",
                       needs_url=True, docs="https://www.twilio.com/docs/usage/webhooks/webhooks-security"),
}

SAMPLES = {
    "stripe": {"id": "evt_1PqHookShieldTest", "object": "event", "api_version": "2024-06-20", "type": "payment_intent.succeeded",
               "created": 1718000000, "livemode": False,
               "data": {"object": {"id": "pi_3PqHookShield", "object": "payment_intent", "amount": 4900, "currency": "usd",
                                   "status": "succeeded", "customer": "cus_Q1hookshield"}}},
    "github": {"ref": "refs/heads/main", "before": "0" * 40, "after": "a" * 40,
               "repository": {"id": 1, "full_name": "acme/shop", "private": False},
               "pusher": {"name": "octocat"}, "commits": [{"id": "a" * 40, "message": "Ship it"}]},
    "slack": {"token": "unused", "team_id": "T0001", "type": "event_callback", "event_id": "Ev0HOOKSHIELD",
              "event": {"type": "app_mention", "user": "U0001", "text": "<@U0BOT> deploy", "channel": "C0001"}},
    "shopify": {"id": 820982911946154508, "email": "jon@example.com", "total_price": "199.00", "currency": "USD",
                "financial_status": "paid", "line_items": [{"title": "IPod Nano - 8GB", "quantity": 1, "price": "199.00"}]},
    "standard": {"type": "invoice.paid", "timestamp": "2024-06-10T12:00:00Z",
                 "data": {"invoice_id": "inv_8842", "amount": 12900, "currency": "eur"}},
    "svix": {"type": "user.created", "data": {"id": "user_29w83sxmDNGwOuEthce5gg56FcC", "email_addresses": [{"email_address": "a@example.com"}]}},
    "generic": {"event": "order.paid", "order_id": "ord_1001", "amount": 4900},
}
TWILIO_SAMPLE = "AccountSid=ACxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx&Body=Hello+from+hookshield&From=%2B15005550006&MessageSid=SMhookshield0001&To=%2B15005550010"


def sample_body(name: str) -> bytes:
    if name == "twilio":
        return TWILIO_SAMPLE.encode()
    return json.dumps(SAMPLES.get(name, SAMPLES["generic"]), separators=(",", ":")).encode()
