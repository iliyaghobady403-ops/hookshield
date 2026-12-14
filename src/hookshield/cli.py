"""hookshield command line interface."""
from __future__ import annotations

import argparse
import json
import os
import shlex
import sys

from . import __version__
from .diagnose import diagnose
from .probe import is_private_target, run_probe, send
from .providers import PROVIDERS, get_provider, sample_body
from .report import probe_markdown, probe_text, scan_json, scan_markdown, scan_sarif, scan_text, use_color
from .scan import RANK, RULES, scan_path

PROVIDER_CHOICES = list(PROVIDERS) + ["generic"]


def _common(p, need_url=False):
    p.add_argument("provider", choices=PROVIDER_CHOICES)
    if need_url:
        p.add_argument("url", help="your webhook endpoint, e.g. http://localhost:3000/webhooks/stripe")
    p.add_argument("--secret", help="signing secret (prefer the HOOKSHIELD_SECRET env var to keep it out of shell history)")
    p.add_argument("--body", help="payload file ('-' for stdin); default: a realistic sample event")
    p.add_argument("--event", help="event/topic header value (github, shopify)")
    p.add_argument("--header-name", help="generic: signature header (default X-Signature)")
    p.add_argument("--algo", choices=["sha1", "sha256", "sha512"], help="generic: HMAC algorithm")
    p.add_argument("--encoding", choices=["hex", "base64"], help="generic: digest encoding")
    p.add_argument("--prefix", help="generic: signature prefix, e.g. 'sha256='")


def build_parser():
    p = argparse.ArgumentParser(prog="hookshield", description="Sign, replay, verify and attack-test webhooks locally. "
                                "Static-audit webhook handlers for signature-verification bugs.")
    p.add_argument("--version", action="version", version=f"hookshield {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("sign", help="print a correctly signed webhook (curl, http or json)")
    _common(s)
    s.add_argument("--url", default="http://localhost:3000/webhook")
    s.add_argument("--timestamp", type=int)
    s.add_argument("--format", choices=["curl", "http", "json"], default="curl")

    s = sub.add_parser("send", help="POST a correctly signed webhook to your dev server")
    _common(s, need_url=True)
    s.add_argument("--allow-remote", action="store_true", help="allow a non-local target you own")

    s = sub.add_parser("verify", help="check a captured webhook and explain why verification fails")
    _common(s)
    s.add_argument("-H", "--header", action="append", default=[], help="'Name: value' (repeatable)")
    s.add_argument("--headers-file", help="raw HTTP headers or a JSON object")
    s.add_argument("--url", help="public URL the provider called (twilio)")
    s.add_argument("--tolerance", type=int, default=300)
    s.add_argument("--json", action="store_true")

    s = sub.add_parser("probe", help="attack-test your endpoint: forged, tampered, truncated, stale, replayed deliveries")
    _common(s, need_url=True)
    s.add_argument("--allow-remote", action="store_true", help="allow a non-local target you own / are authorised to test")
    s.add_argument("-f", "--format", choices=["text", "json", "markdown"], default="text")
    s.add_argument("--timeout", type=float, default=10.0)
    s.add_argument("--min-grade", default="A", help="exit 1 below this grade (default A)")
    s.add_argument("--no-color", action="store_true")

    s = sub.add_parser("scan", help="static audit of webhook handler code")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("-f", "--format", choices=["text", "json", "markdown", "sarif"], default="text")
    s.add_argument("-o", "--output")
    s.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "never"], default="high")
    s.add_argument("--no-color", action="store_true")

    sub.add_parser("providers", help="list supported providers and rules")
    return p


def _secret(args) -> str:
    s = args.secret or os.environ.get("HOOKSHIELD_SECRET")
    if not s:
        raise SystemExit("hookshield: pass --secret or set HOOKSHIELD_SECRET")
    return s


def _provider(args):
    return get_provider(args.provider, header=args.header_name, algo=args.algo, encoding=args.encoding,
                        prefix=args.prefix, event=args.event)


def _body(args, provider) -> bytes:
    if not args.body:
        return sample_body(provider.name)
    if args.body == "-":
        return sys.stdin.buffer.read()
    with open(args.body, "rb") as fh:
        return fh.read()


def _parse_headers(args) -> dict:
    h = {}
    if args.headers_file:
        raw = open(args.headers_file, encoding="utf-8").read()
        try:
            h.update(json.loads(raw))
        except ValueError:
            for line in raw.splitlines():
                if ":" in line and not line.upper().startswith(("POST ", "GET ", "HTTP/")):
                    k, v = line.split(":", 1)
                    h[k.strip()] = v.strip()
    for item in args.header:
        k, _, v = item.partition(":")
        h[k.strip()] = v.strip()
    return h


GRADES = ["F", "D", "C", "B", "A", "A+"]


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "providers":
        for name, p in PROVIDERS.items():
            print(f"{name:<9} {p.title:<26} header: {p.sig_header:<22} {p.docs}")
        print(f"{'generic':<9} {'Any HMAC scheme':<26} --header-name --algo --encoding --prefix")
        print()
        for rid, (n, sev, d) in RULES.items():
            print(f"{rid}  {sev:<8} {n:<26} {d}")
        return 0
    if args.cmd == "scan":
        if not os.path.exists(args.path):
            print(f"hookshield: path not found: {args.path}", file=sys.stderr)
            return 2
        findings, files = scan_path(args.path)
        fmt = {"text": lambda: scan_text(findings, files, color=not args.no_color and not args.output and use_color()),
               "json": lambda: scan_json(findings, files), "markdown": lambda: scan_markdown(findings, files),
               "sarif": lambda: scan_sarif(findings, files)}[args.format]()
        if args.output:
            open(args.output, "w", encoding="utf-8").write(fmt)
        else:
            sys.stdout.write(fmt)
        if args.fail_on == "never":
            return 0
        return 1 if any(RANK[f.severity] >= RANK[args.fail_on] for f in findings) else 0

    provider = _provider(args)
    secret = _secret(args)
    try:
        body = _body(args, provider)
    except OSError as e:
        print(f"hookshield: cannot read --body {args.body!r}: {e.strerror or e}. "
              "--body takes a payload file path ('-' for stdin)", file=sys.stderr)
        return 2

    if args.cmd == "sign":
        headers = {"Content-Type": provider.content_type, **provider.sign(secret, body, ts=args.timestamp, url=args.url)}
        if args.format == "json":
            print(json.dumps({"url": args.url, "headers": headers, "body": body.decode("utf-8", "replace")}, indent=2))
        elif args.format == "http":
            from urllib.parse import urlparse
            u = urlparse(args.url)
            print(f"POST {u.path or '/'}{'?' + u.query if u.query else ''} HTTP/1.1\r\nHost: {u.netloc}")
            for k, v in headers.items():
                print(f"{k}: {v}")
            print(f"Content-Length: {len(body)}\n\n{body.decode('utf-8', 'replace')}")
        else:
            q = shlex.quote
            lines = [f"curl -sS -X POST {q(args.url)}"]
            lines += [f"-H {q(f'{k}: {v}')}" for k, v in headers.items()]
            lines.append(f"--data-binary {q(body.decode('utf-8', 'replace'))}")
            print(" \\\n  ".join(lines))
        return 0

    if args.cmd == "verify":
        res = diagnose(provider, secret, body, _parse_headers(args), url=args.url, tolerance=args.tolerance)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            mark = "✔ VALID" if res["valid"] else "✘ INVALID"
            print(f"{mark}  ({res['reason']})")
            for d in res["diagnosis"]:
                print(f"  → {d}")
        return 0 if res["valid"] else 1

    if not args.allow_remote and not is_private_target(args.url):
        print("hookshield: refusing to target a public host. Only test endpoints you own; "
              "pass --allow-remote to confirm you are authorised.", file=sys.stderr)
        return 2

    if args.cmd == "send":
        headers = {"Content-Type": provider.content_type, **provider.sign(secret, body, url=args.url)}
        status, ms, err = send(args.url, body, headers)
        if err:
            print(f"hookshield: request failed: {err}", file=sys.stderr)
            return 2
        print(f"{status}  {ms:.0f} ms  ({provider.title} signed delivery → {args.url})")
        return 0 if 200 <= status < 300 else 1

    rep = run_probe(args.url, provider, secret, body, timeout=args.timeout)
    if args.format == "json":
        sys.stdout.write(json.dumps(rep, indent=2) + "\n")
    elif args.format == "markdown":
        sys.stdout.write(probe_markdown(rep))
    else:
        sys.stdout.write(probe_text(rep, color=not args.no_color and use_color()))
    if rep["aborted"]:
        return 1
    want = args.min_grade.upper()
    return 0 if want in GRADES and GRADES.index(rep["grade"]) >= GRADES.index(want) else 1
