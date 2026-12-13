"""Output for probe results and static scan findings."""
from __future__ import annotations

import json
import os
import sys

from . import __version__
from .scan import RANK, RULES

URL = "https://github.com/iliyaghobady403-ops/hookshield"
C = {"reset": "\x1b[0m", "bold": "\x1b[1m", "gray": "\x1b[90m", "red": "\x1b[31m", "green": "\x1b[32m",
     "yellow": "\x1b[33m", "blue": "\x1b[34m", "magenta": "\x1b[35m", "cyan": "\x1b[36m"}
SEV_COL = {"critical": "magenta", "high": "red", "medium": "yellow", "low": "blue", "info": "gray"}


def use_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return bool(os.environ.get("FORCE_COLOR")) or sys.stdout.isatty()


def _c(color):
    def c(k, s):
        return f"{C[k]}{s}{C['reset']}" if color else s
    return c


def probe_text(rep: dict, color=True) -> str:
    c = _c(color)
    out = [c("bold", f"hookshield {__version__} probe") + c("gray", f"  ·  {rep['provider']}  ·  {rep['url']}"), ""]
    icon = {"pass": c("green", "✔"), "fail": c("red", "✘"), "warn": c("yellow", "!"), "error": c("red", "?"), "skip": c("gray", "-")}
    for r in rep["results"]:
        st = str(r["status"]) if r["status"] is not None else "---"
        sev = c(SEV_COL.get(r["severity"], "gray"), r["severity"].upper()) if r["verdict"] in ("fail", "warn") else ""
        out.append(f"  {icon[r['verdict']]} {r['title']:<44} {c('cyan', st):<4} {sev}")
        if r["verdict"] != "pass":
            out.append(f"      {c('gray', r['detail'])}")
    out.append("")
    if rep["aborted"]:
        out.append(c("red", "  Baseline failed: your endpoint rejected a correctly signed webhook. ")
                   + c("gray", "Check the secret and that you hash the RAW body (try: hookshield verify)."))
    else:
        g = rep["grade"]
        col = "green" if g.startswith("A") else "yellow" if g in ("B", "C") else "red"
        out.append("  " + c("bold", "Grade: ") + c(col, f"{g}  ({rep['score']}/100)") + c("gray", f"  ·  {rep['failed']} failed"
                   f" · {rep['warnings']} warning" + ("" if rep['warnings'] == 1 else "s")))
    return "\n".join(out) + "\n"


def probe_markdown(rep: dict) -> str:
    sym = {"pass": "✅", "fail": "❌", "warn": "⚠️", "error": "❓", "skip": "➖"}
    out = [f"## 🛡️ hookshield probe — {rep['provider']} — grade **{rep['grade']}**", "",
           "| | Test | Status | Result |", "|---|---|---|---|"]
    for r in rep["results"]:
        out.append(f"| {sym[r['verdict']]} | {r['title']} | {r['status'] or '—'} | {r['detail']} |")
    return "\n".join(out) + "\n"


def scan_text(findings, files, color=True) -> str:
    c = _c(color)
    out = [c("bold", f"hookshield {__version__} scan") + c("gray", f"  ·  {files} files"), ""]
    if not findings:
        out.append(c("green", "  ✔ No webhook verification bugs found."))
        return "\n".join(out) + "\n"
    for f in findings:
        out.append(f"  {c(SEV_COL[f.severity], f.severity.upper()):<8} {c('bold', f.rule)} {c('gray', f.name)}  {f.message}")
        out.append(f"           {c('gray', f'{f.file}:{f.line}')}  {c('cyan', f.snippet)}")
    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    out += ["", "  " + c("bold", "Summary: ") + "  ".join(f"{v} {k}" for k, v in sorted(counts.items(), key=lambda x: -RANK[x[0]]))]
    return "\n".join(out) + "\n"


def scan_json(findings, files) -> str:
    return json.dumps({"tool": "hookshield", "version": __version__, "files": files,
                       "findings": [f.to_dict() for f in findings]}, indent=2) + "\n"


def scan_markdown(findings, files) -> str:
    out = ["## 🛡️ hookshield webhook code audit", ""]
    if not findings:
        return "\n".join(out + ["✅ No webhook verification bugs found."]) + "\n"
    out += ["| Severity | Rule | Location | Problem |", "|---|---|---|---|"]
    for f in findings:
        out.append(f"| {f.severity} | {f.rule} {f.name} | `{f.file}:{f.line}` | {f.message} |")
    return "\n".join(out) + "\n"


def scan_sarif(findings, files) -> str:
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    score = {"critical": "9.1", "high": "7.5", "medium": "5.3", "low": "3.1", "info": "1.0"}
    rules = [{"id": k, "name": n, "shortDescription": {"text": d}, "helpUri": URL + "#rules",
              "properties": {"security-severity": score[s]}} for k, (n, s, d) in RULES.items()]
    res = [{"ruleId": f.rule, "level": level[f.severity], "message": {"text": f.message},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file}, "region": {"startLine": max(1, f.line)}}}]}
           for f in findings]
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
                       "runs": [{"tool": {"driver": {"name": "hookshield", "version": __version__, "informationUri": URL,
                                                     "rules": rules}}, "results": res}]}, indent=2) + "\n"
