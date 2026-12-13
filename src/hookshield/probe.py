"""Attack-test YOUR webhook endpoint: forged, tampered, truncated, stale and replayed deliveries."""
from __future__ import annotations

import ipaddress
import json
import socket
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from urllib.parse import urlparse

from .providers import Provider

WEIGHT = {"critical": 40, "high": 25, "medium": 12, "low": 5}


@dataclass
class CaseResult:
    case: str
    title: str
    expect: str
    status: int | None
    verdict: str  # pass | fail | warn | skip | error
    severity: str
    detail: str

    def to_dict(self):
        return asdict(self)


def is_private_target(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    if host in ("localhost", "host.docker.internal") or host.endswith((".localhost", ".local", ".internal", ".test")):
        return True
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            return False
        if not (ip.is_private or ip.is_loopback or ip.is_link_local):
            return False
    return bool(infos)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def send(url: str, body: bytes, headers: dict, timeout: float = 10.0):
    req = urllib.request.Request(url, data=body, method="POST", headers={"User-Agent": "hookshield/1.0", **headers})
    t0 = time.perf_counter()
    try:
        with _OPENER.open(req, timeout=timeout) as r:
            r.read(65536)
            return r.status, (time.perf_counter() - t0) * 1000, None
    except urllib.error.HTTPError as e:
        return e.code, (time.perf_counter() - t0) * 1000, None
    except (urllib.error.URLError, OSError, TimeoutError) as e:
        return None, (time.perf_counter() - t0) * 1000, str(getattr(e, "reason", e))


def _tamper(body: bytes) -> bytes:
    try:
        obj = json.loads(body)
        if isinstance(obj, dict):
            obj["hookshield_tampered"] = True
            return json.dumps(obj, separators=(",", ":")).encode()
    except (ValueError, UnicodeDecodeError):
        pass
    return body + b"&hookshield_tampered=1" if b"=" in body else body + b" "


def run_probe(url: str, provider: Provider, secret: str, body: bytes, timeout: float = 10.0,
              extra_headers: dict | None = None, delay: float = 0.0) -> dict:
    base = {"Content-Type": provider.content_type, **(extra_headers or {})}
    now = int(time.time())
    results: list = []

    def fire(case, title, expect, severity, req_body, headers, why_fail, why_pass="rejected as expected"):
        status, ms, err = send(url, req_body, {**base, **headers}, timeout)
        if err is not None:
            results.append(CaseResult(case, title, expect, None, "error", severity, f"request failed: {err}"))
            return None
        accepted = 200 <= status < 300
        if expect == "accept":
            verdict = "pass" if accepted else "fail"
            detail = "accepted" if accepted else f"a VALID {provider.title} webhook was rejected ({status})"
        elif expect == "accept-or-dedupe":
            verdict = "warn" if accepted else "pass"
            detail = why_fail if accepted else "duplicate delivery rejected / deduplicated"
        else:
            if accepted:
                verdict, detail = "fail", why_fail
            elif status >= 500:
                verdict, detail = "warn", f"rejected with a server error ({status}) — return a clean 400/401 instead of crashing"
            else:
                verdict, detail = "pass", why_pass
        results.append(CaseResult(case, title, expect, status, verdict, severity, detail))
        if delay:
            time.sleep(delay)
        return status

    def signed(b=body, ts=now, msg_id=None):
        return provider.sign(secret, b, ts=ts, msg_id=msg_id, url=url)

    valid = signed(msg_id="msg_hookshield_baseline")
    st = fire("baseline", "Valid signed delivery is accepted", "accept", "critical", body, valid, "")
    if st is None or not (200 <= st < 300):
        return _summarise(url, provider, results, aborted=True)

    no_sig = {k: v for k, v in signed().items() if k.lower() != provider.sig_header.lower()}
    fire("missing-signature", "Delivery without a signature header", "reject", "critical", body, no_sig,
         "accepts unsigned requests — anyone can forge events")
    wrong = provider.sign(secret + "-hookshield-wrong", body, ts=now, url=url)
    if provider.name in ("standard", "svix"):
        wrong = provider.sign("whsec_aG9va3NoaWVsZC13cm9uZy1rZXktMDAwMDAw", body, ts=now, url=url)
    fire("wrong-secret", "Signature made with the wrong secret", "reject", "critical", body, wrong,
         "accepts signatures from any secret — verification is not enforced")
    fire("tampered-body", "Body modified after signing", "reject", "critical", _tamper(body), signed(),
         "signature is not checked against the raw body — payloads can be altered")
    fire("truncated-signature", "Signature truncated to 8 characters", "reject", "high", body,
         provider.mangle(signed(), lambda s: s[:8]),
         "accepts a prefix of the signature — likely startsWith()/substring comparison")
    fire("empty-signature", "Signature header present but empty", "reject", "high", body,
         provider.mangle(signed(), lambda s: ""), "accepts an empty signature value")
    if provider.timestamped:
        fire("stale-timestamp", "Correctly signed but 1 hour old", "reject", "high", body, signed(ts=now - 3600),
             "no timestamp tolerance — captured requests can be replayed forever")
        fire("future-timestamp", "Correctly signed but 1 hour in the future", "reject", "medium", body,
             signed(ts=now + 3600), "accepts timestamps from the future — tolerance must be two-sided")
    if provider.name == "github":
        import hashlib
        import hmac as _h
        legacy = {k: v for k, v in signed().items() if k != "X-Hub-Signature-256"}
        legacy["X-Hub-Signature"] = "sha1=" + _h.new(secret.encode(), body, hashlib.sha1).hexdigest()
        fire("sha1-downgrade", "Only legacy SHA-1 signature supplied", "reject", "medium", body, legacy,
             "falls back to the legacy SHA-1 X-Hub-Signature header")
    fire("replay", "Exact duplicate of a delivered event", "accept-or-dedupe", "low", body, valid,
         "duplicate accepted — make sure processing is idempotent (dedupe on the event/delivery id)")
    return _summarise(url, provider, results)


def _summarise(url, provider, results, aborted=False) -> dict:
    score = 100
    for r in results:
        if r.verdict == "fail":
            score -= WEIGHT.get(r.severity, 10) if r.case != "baseline" else 100
        elif r.verdict == "warn":
            score -= 3
    score = max(0, score)
    grade = "A+" if score == 100 else "A" if score >= 95 else "B" if score >= 85 else "C" if score >= 70 else "D" if score >= 50 else "F"
    if aborted:
        grade = "?"
    return {"tool": "hookshield", "url": url, "provider": provider.name, "aborted": aborted, "score": score if not aborted else None,
            "grade": grade, "results": [r.to_dict() for r in results],
            "failed": sum(r.verdict == "fail" for r in results), "warnings": sum(r.verdict == "warn" for r in results)}
