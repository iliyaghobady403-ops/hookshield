"""Static audit of webhook handler code for signature-verification bugs (Python, JS/TS, Go, Ruby, PHP, Java, C#)."""
from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass

EXTS = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rb", ".php", ".java", ".kt", ".cs", ".rs"}
SKIP = {".git", "node_modules", ".venv", "venv", "dist", "build", "vendor", "target", "__pycache__", ".next", "coverage"}
RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

RULES = {
    "HS001": ("timing-unsafe-compare", "high", "Signature compared with ==/=== instead of a constant-time function"),
    "HS002": ("prefix-compare", "critical", "Signature checked with startsWith/includes/in — a prefix or substring passes"),
    "HS003": ("no-constant-time-compare", "medium", "HMAC computed but no constant-time comparison anywhere in the file"),
    "HS004": ("parsed-body-signed", "high", "HMAC computed over re-serialised JSON instead of the raw request body"),
    "HS005": ("missing-timestamp-check", "medium", "Timestamped scheme verified without checking the timestamp age (replayable)"),
    "HS006": ("hardcoded-secret", "high", "Webhook signing secret hard-coded in source"),
    "HS007": ("weak-hmac", "medium", "HMAC-SHA1/MD5 used for webhook signatures"),
    "HS008": ("unverified-webhook-route", "high", "Webhook route with no signature verification at all"),
    "HS009": ("verification-bypass", "high", "Signature verification can be switched off"),
    "HS010": ("raw-body-lost", "high", "Stripe-style SDK verification receives an already-parsed body"),
}

CT = re.compile(r"compare_digest|timingSafeEqual|hmac\.Equal|ConstantTimeCompare|secure_compare|secure_compare|hash_equals|"
                r"MessageDigest\.isEqual|FixedTimeEquals|constant_time|constantTimeEq|ct_eq|safeCompare|timing_safe|"
                r"constructEvent|construct_event|Webhook\.construct|wh\.verify|webhook\.verify|verifyWebhook|"
                r"validateRequest|verify_webhook|Webhook\(\S*\)\.verify|crypto\.subtle\.verify", re.I)
HMAC = re.compile(r"hmac\.new|createHmac|hmac\.New|OpenSSL::HMAC|hash_hmac|Mac\.getInstance|HMACSHA(1|256|512)|Hmac::<|"
                  r"HMAC\.new|crypto\.subtle\.sign|hmac\.digest", re.I)
SIGVAR = r"[\w.\[\]'\"]*(?:sig|signature|digest|hmac|mac|hash|expected|computed)[\w.\[\]'\"]*"
EQ_CMP = re.compile(r"(?i)(?:" + SIGVAR + r"\s*(?:===|!==|==|!=)\s*[\w.\[\]'\"(]+|[\w.\[\]'\")]+\s*(?:===|!==|==|!=)\s*" + SIGVAR + r")")
EQ_FALSE = re.compile(r"(?i)(===?|!==?)\s*(null|undefined|none|nil|''|\"\"|0|true|false)\b|\b(null|undefined|none|nil)\s*(===?|!==?)|"
                      r"\.length|len\(|typeof|\.size\b|algorithm|\balgo\b|scheme|version|\.status|startswith\(['\"]sha|"
                      r"\bis_?valid\b|\bvalid\b\s*==")
JAVA_EQ = re.compile(r"(?i)" + SIGVAR + r"\.equals(?:IgnoreCase)?\(")
PREFIX = re.compile(r"(?i)(?:" + SIGVAR + r"\.(?:startsWith|startswith|includes|indexOf|endsWith|contains)\(|"
                    r"\.(?:startsWith|startswith|includes|indexOf|contains)\(\s*" + SIGVAR + r"\s*\)|"
                    r"\b" + SIGVAR + r"\s+in\s+[\w.]+(?:\[|\.get\(|\s*$|\s*:))")
PARSED = re.compile(r"JSON\.stringify\(\s*(?:req|request|ctx\.request|event|c\.req)\.body|json\.dumps\(\s*request\.(?:json|get_json|data)|"
                    r"json\.dumps\(\s*(?:payload|data|body|event)\s*[,)]|\.to_json\b|json_encode\(\s*\$request->all|JSON\.stringify\(\s*(?:payload|body|data)\s*\)")
TS_HEADER = re.compile(r"x-slack-request-timestamp|webhook-timestamp|svix-timestamp|stripe-signature|X-Twilio|x-timestamp|request-timestamp", re.I)
TIME_CHECK = re.compile(r"time\.time\(|Date\.now\(|time\.Now\(|Time\.now|\btime\(\)|DateTime\.(?:Utc)?Now|datetime\.(?:now|utcnow)|"
                        r"Instant\.now|currentTimeMillis|tolerance|max_?age|abs\(|Math\.abs|SystemTime::now|time\.Since|"
                        r"constructEvent|construct_event|\.verify\(", re.I)
SECRET = re.compile(r"whsec_[A-Za-z0-9+/=]{16,}|(?i:(?:webhook|signing|hook|endpoint)[_-]?secret)\s*[:=]\s*['\"][^'\"\s]{8,}['\"]")
ENV_LOOKUP = re.compile(r"environ|getenv|process\.env|ENV\[|config\(|settings\.|os\.Getenv|Deno\.env", re.I)
WEAK = re.compile(r"createHmac\(\s*['\"](?:sha1|md5)['\"]|hmac\.new\([^\n]*hashlib\.(?:sha1|md5)|hmac\.New\(\s*(?:sha1|md5)\.New|"
                  r"hash_hmac\(\s*['\"](?:sha1|md5)['\"]|HmacSHA1|HmacMD5|HMACSHA1|OpenSSL::Digest\.new\(['\"](?:sha1|md5)|digestmod\s*=\s*['\"]?(?:sha1|md5)", re.I)
ROUTE = re.compile(r"(?:(?:app|router|r|server|api|fastify|bp|blueprint|route|mux|e|g)\.(?:post|all|route|add_url_rule|handle|HandleFunc|POST)\(|"
                   r"@(?:app|router|bp|api|blueprint)\.(?:post|route|api_route)\(|HandleFunc\(|Route::post\(|\bpost\s+['\"]|@PostMapping\(|\[HttpPost)"
                   r"[^\n]{0,60}webhook", re.I)
VERIFY_ANY = re.compile(r"hmac|signature|verify|constructEvent|construct_event|compare_digest|timingSafeEqual|svix|standardwebhooks|"
                        r"x-hub-signature|validateRequest|webhook-signature|validate_signature", re.I)
BYPASS = re.compile(r"(?i)skip_?(?:sig|signature|verif)\w*\s*[:=]|SKIP_WEBHOOK|DISABLE_?(?:WEBHOOK_)?(?:SIG|SIGNATURE|VERIF)\w*|"
                    r"verify_?signature\s*[:=]\s*(?:false|False|0)|INSECURE_?SKIP|noVerify|bypass_?(?:sig|verif)|"
                    r"if\s*\(?\s*(?:process\.env\.NODE_ENV\s*[!=]==?\s*['\"](?:development|test)|settings\.DEBUG|app\.debug|DEBUG)\b[^\n]*(?:return|next\(\)|pass)")
JSON_MW = re.compile(r"app\.use\(\s*(?:express\.json|bodyParser\.json)\(|express\.json\(\)|bodyParser\.json\(\)")
RAW_MW = re.compile(r"express\.raw\(|bodyParser\.raw\(|rawBody|raw_body|req\.rawBody|request\.body\s*=\s*await\s+request\.text|\.text\(\)|get_data\(|"
                    r"\bverify\s*:\s*\(|bodyParser:\s*false|ReadAll\(", re.I)
SDK_PARSED = re.compile(r"constructEvent\(\s*(?:req|request)\.body\b|construct_event\(\s*request\.(?:json|get_json)", re.I)


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    file: str
    line: int
    snippet: str = ""

    @property
    def name(self):
        return RULES[self.rule][0]

    def to_dict(self):
        d = asdict(self)
        d["name"] = self.name
        return d


def _comment(line: str) -> bool:
    s = line.lstrip()
    return s.startswith(("#", "//", "*", "/*", "--"))


def scan_text(text: str, rel: str) -> list:
    out = []
    lines = text.splitlines()
    low = text.lower()
    relevant = any(k in low for k in ("webhook", "signature", "hmac", "x-hub-", "svix", "stripe"))
    if not relevant:
        return out
    has_ct = bool(CT.search(text))
    has_hmac = bool(HMAC.search(text))

    def add(rule, ln, msg=None):
        snippet = lines[ln - 1].strip()[:140] if 0 < ln <= len(lines) else ""
        out.append(Finding(rule, RULES[rule][1], msg or RULES[rule][2], rel, ln, snippet))

    eq_hit = False
    for i, line in enumerate(lines, 1):
        if _comment(line):
            continue
        if SDK_PARSED.search(line) and JSON_MW.search(text) and not RAW_MW.search(text):
            add("HS010", i, "constructEvent() receives req.body after express.json() parsed it — "
                            "signature checks will fail or be bypassed; mount express.raw() on the webhook route")
        if CT.search(line):
            continue
        if PREFIX.search(line) and re.search(r"(?i)sig|hmac|digest", line):
            add("HS002", i)
            continue
        if (EQ_CMP.search(line) or JAVA_EQ.search(line)) and not EQ_FALSE.search(line) and (has_hmac or re.search(r"(?i)signature", line)):
            if re.search(r"(?i)(sig|signature|digest|hmac)", line):
                add("HS001", i)
                eq_hit = True
                continue
        if PARSED.search(line) and (has_hmac or "constructevent" in low or "signature" in low):
            add("HS004", i)
        m = SECRET.search(line)
        if m and not ENV_LOOKUP.search(line):
            add("HS006", i, "Webhook signing secret hard-coded in source — load it from the environment / a secret manager")
        if WEAK.search(line) and "twilio" not in low:
            add("HS007", i)
        if BYPASS.search(line) and not any(f.rule == "HS009" for f in out):
            add("HS009", i)
    if has_hmac and not has_ct and not eq_hit and not any(f.rule == "HS002" for f in out):
        ln = next((i for i, l in enumerate(lines, 1) if HMAC.search(l)), 1)
        add("HS003", ln)
    if has_hmac and TS_HEADER.search(text) and not TIME_CHECK.search(text):
        ln = next((i for i, l in enumerate(lines, 1) if TS_HEADER.search(l)), 1)
        add("HS005", ln)
    if not VERIFY_ANY.search(text):
        m = ROUTE.search(text)
        if m:
            add("HS008", text.count("\n", 0, m.start()) + 1,
                "Webhook route accepts requests without any signature verification — anyone can POST fake events")
    return out


def scan_path(path: str) -> tuple:
    findings, files = [], 0
    if os.path.isfile(path):
        targets = [(path, os.path.basename(path))]
    else:
        targets = []
        for d, dirs, fns in os.walk(path):
            dirs[:] = sorted(x for x in dirs if x not in SKIP)
            for fn in sorted(fns):
                if os.path.splitext(fn)[1].lower() in EXTS:
                    full = os.path.join(d, fn)
                    targets.append((full, os.path.relpath(full, path).replace(os.sep, "/")))
    for full, rel in targets:
        try:
            if os.path.getsize(full) > 1_000_000:
                continue
            with open(full, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        files += 1
        findings.extend(scan_text(text, rel))
    findings.sort(key=lambda f: (-RANK[f.severity], f.file, f.line))
    return findings, files
