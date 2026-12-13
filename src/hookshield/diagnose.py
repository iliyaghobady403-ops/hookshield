"""Explain WHY a captured webhook fails verification (the #1 webhook support question)."""
from __future__ import annotations

import json
import time

from .providers import Provider


def _variants(body: bytes):
    yield "body with surrounding whitespace stripped", body.strip()
    yield "body with a trailing newline", body + b"\n"
    yield "body with CRLF line endings normalised to LF", body.replace(b"\r\n", b"\n")
    yield "body with LF converted to CRLF", body.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    try:
        obj = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return
    yield "JSON re-serialised compactly (JSON.stringify(req.body))", json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()
    yield "JSON re-serialised with Python defaults (json.dumps(request.json))", json.dumps(obj).encode()
    yield "JSON re-serialised with sorted keys", json.dumps(obj, sort_keys=True).encode()
    yield "JSON pretty-printed", json.dumps(obj, indent=2).encode()


def diagnose(provider: Provider, secret: str, body: bytes, headers: dict, url: str | None = None,
             tolerance: int = 300, now: float | None = None) -> dict:
    now = time.time() if now is None else now
    ok, reason = provider.verify(secret, body, headers, url=url, tolerance=tolerance, now=now)
    result = {"valid": ok, "reason": reason, "diagnosis": [], "provider": provider.name}
    if ok:
        result["diagnosis"].append("Signature and timestamp are valid — your receiver should accept this request.")
        return result
    if reason.startswith("missing"):
        result["diagnosis"].append(f"The request has no {provider.sig_header} header. Is a proxy/CDN stripping headers, "
                                   "or is the sender configured without a signing secret?")
        return result
    if reason.startswith("timestamp outside"):
        result["diagnosis"].append("The signature is correct but the timestamp is too old/new. Either this is a replay, "
                                   "your clock is skewed (check NTP), or you are re-testing an old captured event — "
                                   "use 'hookshield sign' to create a fresh one.")
        return result
    far = tolerance * 10_000
    for label, variant in _variants(body):
        if variant != body and provider.verify(secret, variant, headers, url=url, tolerance=far, now=now)[0]:
            result["diagnosis"].append(
                f"It verifies against the {label}. Your framework changed the raw bytes before you hashed them — "
                "always compute the HMAC over the exact raw request body (express.raw(), request.get_data(), "
                "await req.text(), io.ReadAll(r.Body)).")
            return result
    for label, s in (("secret with surrounding whitespace/newline removed", secret.strip()),
                     ("secret without the 'whsec_' prefix", secret[6:] if secret.startswith("whsec_") else None),
                     ("secret with a 'whsec_' prefix", "whsec_" + secret if not secret.startswith("whsec_") else None)):
        if s and s != secret and provider.verify(s, body, headers, url=url, tolerance=far, now=now)[0]:
            result["diagnosis"].append(f"It verifies with the {label}. Fix how the secret is loaded "
                                       "(a trailing newline in an env file is the classic cause).")
            return result
    if provider.name == "twilio":
        result["diagnosis"].append("Twilio signs the full public URL including scheme, host, port and query string. "
                                   "Behind a proxy/ngrok, verify against the URL Twilio called, not the internal one.")
    result["diagnosis"].append("No body/secret variant matches. You are most likely using the wrong secret "
                               "(test vs live mode, a CLI listener secret vs the dashboard endpoint secret, or a rotated key).")
    return result
