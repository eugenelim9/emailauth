#!/usr/bin/env python3
"""emailauth: free email-authentication checker (SPF / DKIM / DMARC / MX / MTA-STS / TLS-RPT).

PASSIVE PUBLIC DNS LOOKUPS ONLY, sent to a public DNS-over-HTTPS resolver
(Cloudflare by default). No port scanning, no HTTP requests to the target,
no data stored. Stdlib only.

Usage:  python emailauth.py example.com [--json] [--resolver cloudflare|google]
Library: analyze(domain, resolver) where resolver(name, rtype) -> list[str]
         (raises DnsError on SERVFAIL/timeouts; returns [] for NXDOMAIN/no data).
"""
import argparse
import ipaddress
import json
import re
import sys
import urllib.parse
import urllib.request

MAX_SPF_LOOKUPS = 10
MAX_QUERIES = 60  # hard cap per run (abuse/politeness limit)
DKIM_SELECTORS = [
    "default", "google", "selector1", "selector2", "k1", "k2", "k3", "s1", "s2",
    "mail", "dkim", "smtp", "mandrill", "mxvault", "everlytickey1", "mte1",
    "zendesk1", "zendesk2", "sig1", "scph1", "protonmail", "protonmail2",
    "protonmail3", "fm1", "fm2", "fm3",
]
PROVIDERS = [  # (substring of MX host, SPF include)
    ("google.com", "include:_spf.google.com"),
    ("googlemail.com", "include:_spf.google.com"),
    ("protection.outlook.com", "include:spf.protection.outlook.com"),
    ("zoho.com", "include:zoho.com"),
    ("messagingengine.com", "include:spf.messagingengine.com"),
    ("protonmail.ch", "include:_spf.protonmail.ch"),
]


class DnsError(Exception):
    pass


class QueryBudget(Exception):
    pass


# ---------------------------------------------------------------- resolvers
def parse_txt_data(data):
    """DoH TXT data looks like '"abc" "def"' -> 'abcdef' (RFC 7208 4.5 join)."""
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', data)
    if parts:
        return "".join(p.replace('\\"', '"').replace("\\\\", "\\") for p in parts)
    return data.strip()


def doh_resolver(provider="cloudflare", timeout=8):
    base = {"cloudflare": "https://cloudflare-dns.com/dns-query",
            "google": "https://dns.google/resolve"}[provider]
    types = {"TXT": 16, "MX": 15}

    def resolve(name, rtype):
        url = base + "?" + urllib.parse.urlencode({"name": name, "type": rtype})
        req = urllib.request.Request(url, headers={"accept": "application/dns-json",
                                                   "user-agent": "emailauth-checker/0.1"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                j = json.load(r)
        except Exception as e:  # network/HTTP/parse
            raise DnsError(str(e))
        status = j.get("Status")
        if status == 3:
            return []
        if status != 0:
            raise DnsError("DNS status %s for %s" % (status, name))
        out = []
        for a in j.get("Answer", []):
            if a.get("type") == types[rtype]:
                out.append(parse_txt_data(a["data"]) if rtype == "TXT" else a["data"].strip())
        return out
    return resolve


def fixture_resolver(table):
    """table: {"name|TYPE": [..] | "SERVFAIL"}; missing key = NXDOMAIN/no data."""
    def resolve(name, rtype):
        v = table.get("%s|%s" % (name.lower().rstrip("."), rtype))
        if v == "SERVFAIL":
            raise DnsError("SERVFAIL")
        return list(v) if v else []
    return resolve


class Counting:
    def __init__(self, resolver, cap=MAX_QUERIES):
        self.r, self.cap, self.n = resolver, cap, 0

    def __call__(self, name, rtype):
        self.n += 1
        if self.n > self.cap:
            raise QueryBudget()
        return self.r(name, rtype)


# ---------------------------------------------------------------- domain
LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def normalize_domain(raw):
    d = (raw or "").strip().lower().rstrip(".")
    d = re.sub(r"^[a-z]+://", "", d)
    d = d.split("/")[0]
    if "@" in d:
        d = d.split("@")[-1]
    if not d.isascii():  # IDNA2003 vs IDNA2008 differ (faß.de); require the unambiguous xn-- form
        raise ValueError("international names: enter the xn-- (punycode) form")
    labels = d.split(".")
    if len(d) > 253 or len(labels) < 2 or not all(LABEL.match(l) for l in labels):
        raise ValueError("enter a domain like example.com")
    if labels[-1].isdigit():
        raise ValueError("IP addresses are not accepted; enter a domain name")
    if labels[-1] in ("local", "localhost", "internal", "invalid", "test", "example"):
        raise ValueError("reserved/private domain names are not accepted")
    return d


# ---------------------------------------------------------------- SPF
MECHS = {"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"}
TERM = re.compile(r"^([+\-~?])?([A-Za-z][A-Za-z0-9_.\-]*)(?:([:=])(.*)|(/.*))?$")
CIDR2 = re.compile(r"^(?:/([0-9]{1,2}))?(?://([0-9]{1,3}))?$")
HEX = re.compile(r"^[0-9a-fA-F]{1,4}$")
DMARC_URI = re.compile(r"^\s*mailto:[^@\s]+@[^@\s]+\.[^@\s]+(![0-9]+[kmgt]?)?\s*$", re.I)


def find_spf(txts):
    return [t for t in txts if re.match(r"^v=spf1(\s|$)", t.strip(), re.I)]


def valid_ip4(ip):
    o = ip.split(".")
    return len(o) == 4 and all(re.match(r"^(0|[1-9][0-9]{0,2})$", x) and int(x) <= 255 for x in o)


def valid_ip6(ip):
    if not re.match(r"^[0-9a-fA-F:.]+$", ip) or ip.count("::") > 1 or ":::" in ip:
        return False
    s = ip
    if "." in s:
        i = s.rfind(":")
        if i < 0 or not valid_ip4(s[i + 1:]):
            return False
        s = s[:i + 1] + "0:0"
    if "::" in s:
        left, right = s.split("::")
        groups = (left.split(":") if left else []) + (right.split(":") if right else [])
        if len(groups) > 7:
            return False
    else:
        groups = s.split(":")
        if len(groups) != 8:
            return False
    return all(HEX.match(g) for g in groups)


def valid_ip(kind, val):
    if not val:
        return False
    parts = val.split("/")
    if len(parts) > 2:
        return False
    ip, cidr = parts[0], (parts[1] if len(parts) == 2 else None)
    if kind == "ip4":
        if not valid_ip4(ip):
            return False
        return cidr is None or bool(re.match(r"^[0-9]{1,2}$", cidr) and int(cidr) <= 32)
    if not valid_ip6(ip):
        return False
    return cidr is None or bool(re.match(r"^[0-9]{1,3}$", cidr) and int(cidr) <= 128)


def parse_spf(record):
    """-> (terms, errors). term = dict(q, name, value, kind)"""
    terms, errors = [], []
    toks = record.strip().split()
    seen_mod = set()
    for tok in toks[1:]:
        m = TERM.match(tok)
        if not m:
            errors.append("cannot parse term '%s'" % tok)
            continue
        q, name, sep, val, slash = m.group(1), m.group(2).lower(), m.group(3), m.group(4), m.group(5)
        if slash is not None:  # 'a/24', 'mx//64': CIDR with no domain (RFC 7208 5.3/5.4)
            if name not in ("a", "mx"):
                errors.append("cannot parse term '%s'" % tok)
                continue
            val = slash
        if sep == "=":  # modifier
            if name in ("redirect", "exp"):
                if name in seen_mod:
                    errors.append("modifier '%s' appears more than once" % name)
                seen_mod.add(name)
                if not val:
                    errors.append("modifier '%s' has no domain" % name)
                if q:
                    errors.append("modifier '%s' cannot have a qualifier" % name)
                terms.append(dict(q=None, name=name, value=val, kind="mod"))
            else:
                terms.append(dict(q=None, name=name, value=val, kind="unknown-mod"))  # allowed by RFC
            continue
        if name not in MECHS:
            errors.append("unknown mechanism '%s'" % tok)
            continue
        q = q or "+"
        if name in ("include", "exists") and not val:
            errors.append("'%s' needs a domain (%s:example.com)" % (name, name))
        if name == "all" and sep:
            errors.append("'all' takes no value")
        if name in ("ip4", "ip6") and not valid_ip(name, val):
            errors.append("invalid %s address/range '%s'" % (name, val))
        if name in ("a", "mx"):
            v = val or ""
            i = v.find("/")
            dom, cidr = (v, "") if i < 0 else (v[:i], v[i:])
            if sep and not dom and not cidr:
                errors.append("'%s:' has an empty domain" % name)
            if cidr:
                cm = CIDR2.match(cidr)
                if not cm or (cm.group(1) and int(cm.group(1)) > 32) or (cm.group(2) and int(cm.group(2)) > 128):
                    errors.append("bad CIDR in '%s'" % tok)
        terms.append(dict(q=q, name=name, value=val, kind="mech"))
    return terms, errors


def analyze_spf(domain, resolve):
    res = dict(status="missing", record=None, lookups=0, all=None, errors=[], warnings=[], includes=[], redirect_chain=[])
    try:
        txts = resolve(domain, "TXT")
    except DnsError as e:
        res.update(status="dns_error", errors=[str(e)])
        return res
    recs = find_spf(txts)
    if not recs:
        return res
    if len(recs) > 1:
        res.update(status="permerror", record=recs,
                   errors=["%d SPF records found; RFC 7208 §4.5 allows exactly one (receivers return PermError)" % len(recs)])
        return res
    res["record"] = recs[0]
    count = [0]
    aborted = [False]
    memo = {}
    temp = []
    errors = res["errors"]

    def fetch(target):
        if target not in memo:
            try:
                memo[target] = find_spf(resolve(target, "TXT"))
            except DnsError as e:
                memo[target] = e
        return memo[target]

    def walk(dom, rec, depth, path, on_chain=True):
        """Returns this record's effective 'all' token, None if it has none, '?' if unknown."""
        terms, perrs = parse_spf(rec)
        errors.extend(perrs if depth == 0 else ["in %s: %s" % (dom, p) for p in perrs])
        own = next((t for t in terms if t["name"] == "all" and t["kind"] == "mech"), None)
        result = (own["q"] + "all") if own else None
        if own and any(t["kind"] == "mod" and t["name"] == "redirect" for t in terms):
            w = "redirect= is ignored because the record also has 'all' (RFC 7208 §6.1): receivers never follow it"
            res["warnings"].append(w if depth == 0 else "in %s: %s" % (dom, w))
        for t in terms:
            n = t["name"]
            if t["kind"] == "mech" and n in ("include", "a", "mx", "ptr", "exists"):
                count[0] += 1
                if n == "ptr":
                    res["warnings"].append("'ptr' is deprecated (RFC 7208 §5.5): slow, unreliable, and costs a lookup")
            is_redirect = n == "redirect" and t["kind"] == "mod" and own is None and bool(t["value"])
            if is_redirect:
                count[0] += 1
                result = "?"
            if (is_redirect or (n == "include" and t["kind"] == "mech" and t["value"])) and "%" not in t["value"]:
                target = t["value"].lower().rstrip(".")
                if depth == 0 and n == "include":
                    res["includes"].append(target)
                if count[0] > MAX_SPF_LOOKUPS:
                    aborted[0] = True  # over the limit already: report it instead of walking further
                    continue
                if target in path:
                    errors.append("loop: %s %s itself (directly or through a chain)" % (target, "redirects to" if n == "redirect" else "includes"))
                    continue
                sub = fetch(target)
                if isinstance(sub, DnsError):
                    temp.append("could not look up %s: %s (receivers treat this as a temporary error, not a permanent one)" % (target, sub))
                elif not sub:
                    errors.append("%s target %s has no SPF record (PermError)" % (n, target))
                elif len(sub) > 1:
                    errors.append("%s target %s has multiple SPF records (PermError)" % (n, target))
                elif depth >= 10:
                    errors.append("nesting too deep")
                else:
                    if is_redirect and on_chain:
                        res["redirect_chain"].append(target)
                    r = walk(target, sub[0], depth + 1, path | {target}, on_chain and is_redirect)
                    if n == "redirect":
                        result = r
        return result

    final = walk(domain, recs[0], 0, {domain})
    res["lookups"] = count[0]
    top, _ = parse_spf(recs[0])
    ai = next((i for i, t in enumerate(top) if t["name"] == "all" and t["kind"] == "mech"), -1)
    if ai >= 0 and any(t["kind"] == "mech" for t in top[ai + 1:]):
        res["warnings"].append("mechanisms after 'all' are never evaluated")
    if final not in (None, "?"):
        res["all"] = final
    elif final is None:
        res["warnings"].append("no 'all' at the end: unlisted senders get a neutral result")
    if count[0] > MAX_SPF_LOOKUPS:
        errors.append("%d%s DNS lookups; limit is %d (RFC 7208 §4.6.4), receivers return PermError" % (
            count[0], "+" if aborted[0] else "", MAX_SPF_LOOKUPS))
    if errors:
        res["status"] = "permerror"
    elif temp:
        res.update(status="dns_error", errors=temp)
    else:
        res["status"] = "valid"
    return res


# ---------------------------------------------------------------- DMARC
POLICIES = ("none", "quarantine", "reject")


def parse_dmarc(rec):
    """-> (tags, errors, warnings, valid_rua_count). Invalid rua/ruf URIs are ignored (RFC 7489 6.3);
    a missing/invalid p= with a valid rua is treated as monitor-only (RFC 7489 6.6.3)."""
    tags, errors, warnings = {}, [], []
    parts = [p.strip() for p in rec.strip().split(";") if p.strip()]
    for i, p in enumerate(parts):
        k, eq, v = p.partition("=")
        k, v = k.strip().lower(), v.strip()
        if not eq or not k:
            errors.append("malformed tag '%s'" % p)
            continue
        if i == 0 and (k != "v" or v != "DMARC1"):
            errors.append("record must start with v=DMARC1")
        if k in tags:
            errors.append("duplicate tag '%s'" % k)
        tags[k] = v
    good_rua = 0
    for t in ("rua", "ruf"):
        if t in tags:
            for u in tags[t].split(","):
                if DMARC_URI.match(u):
                    good_rua += 1 if t == "rua" else 0
                else:
                    warnings.append("%s has an invalid URI '%s': receivers ignore it (use mailto:name@example.com)" % (t, u.strip()))
    if "p" not in tags or tags["p"].lower() not in POLICIES:
        if good_rua:
            warnings.append("p= is %s: receivers treat this record as monitor-only because rua is valid (RFC 7489 §6.6.3)" % (
                "missing" if "p" not in tags else "invalid ('%s')" % tags["p"]))
            tags["p"] = "none"
        elif "p" not in tags:
            errors.append("missing required p= policy")
        else:
            errors.append("p=%s is not none/quarantine/reject" % tags["p"])
    if "sp" in tags and tags["sp"].lower() not in POLICIES:
        errors.append("sp=%s is invalid" % tags["sp"])
    if "pct" in tags and not (re.match(r"^[0-9]{1,3}$", tags["pct"]) and int(tags["pct"]) <= 100):
        errors.append("pct must be 0-100")
    for t in ("adkim", "aspf"):
        if t in tags and tags[t].lower() not in ("r", "s"):
            errors.append("%s must be r or s" % t)
    return tags, errors, warnings, good_rua


def analyze_dmarc(domain, resolve):
    res = dict(status="missing", record=None, policy=None, pct=100, rua=False, errors=[], warnings=[],
               declared_policy=None, inherited_from=None, sp=None)
    labels = domain.split(".")
    hosts = [domain] + [".".join(labels[i:]) for i in range(1, len(labels) - 1)][:3]  # org-domain fallback (no PSL)
    recs, found = [], None
    for h in hosts:
        try:
            txts = resolve("_dmarc." + h, "TXT")
        except DnsError as e:
            if h == domain:
                res.update(status="dns_error", errors=[str(e)])
                return res
            continue
        recs = [t for t in txts if re.match(r"^\s*v=DMARC1\s*(;|$)", t, re.I)]
        if recs:
            found = h
            break
    if not recs:
        return res
    if found != domain:
        res["inherited_from"] = found
    if len(recs) > 1:
        res.update(status="invalid", record=recs,
                   errors=["multiple DMARC records; RFC 7489 §6.6.3 says receivers ignore them all"])
        return res
    tags, errors, warnings, good_rua = parse_dmarc(recs[0])
    res.update(record=recs[0], errors=errors, warnings=warnings)
    if tags.get("p", "").lower() in POLICIES:
        res["declared_policy"] = tags["p"].lower()
    if errors:
        res["status"] = "invalid"
        return res
    res["status"] = "valid"
    res["policy"] = tags["p"].lower()
    if found != domain and tags.get("sp", "").lower() in POLICIES:
        res["policy"] = tags["sp"].lower()  # subdomain policy applies to a subdomain
    res["sp"] = tags.get("sp", "").lower() or None
    res["pct"] = int(tags.get("pct", 100))
    res["rua"] = good_rua > 0
    if res["policy"] == "none":
        res["warnings"].append("p=none only monitors; spoofed mail is still delivered")
    if res["policy"] != "none" and res["pct"] < 100:
        res["warnings"].append("pct=%d means only that share of failing mail gets the policy" % res["pct"])
    if res["sp"] == "none" and res["policy"] != "none" and found == domain:
        res["warnings"].append("sp=none leaves every subdomain unprotected (monitor only)")
    if not res["rua"]:
        res["warnings"].append("no valid rua= address, so you will not receive aggregate reports")
    return res


# ---------------------------------------------------------------- DKIM / misc
def analyze_dkim(domain, resolve):
    found, errs = [], 0
    for s in DKIM_SELECTORS:
        try:
            for t in resolve("%s._domainkey.%s" % (s, domain), "TXT"):
                if re.search(r"(^|;)\s*p\s*=", t) or re.match(r"^\s*v=DKIM1", t, re.I):
                    m = re.search(r"(^|;)\s*p\s*=\s*([^;]*)", t)
                    revoked = bool(m) and not m.group(2).strip()
                    found.append(dict(selector=s, revoked=revoked))
        except DnsError:
            errs += 1
    return dict(status="found" if any(not f["revoked"] for f in found) else "not_found",
                selectors=found, checked=len(DKIM_SELECTORS), errors=errs)


def analyze_mx(domain, resolve):
    try:
        recs = resolve(domain, "MX")
    except DnsError as e:
        return dict(status="dns_error", hosts=[], error=str(e))
    hosts = [r.split()[-1].lower().rstrip(".") for r in recs if r.split()]
    if len(recs) == 1 and recs[0].split()[-1] == ".":
        return dict(status="null", hosts=[])
    return dict(status="ok" if hosts else "none", hosts=hosts)


def presence(name, pattern, resolve):
    try:
        return any(re.match(pattern, t.strip(), re.I) for t in resolve(name, "TXT"))
    except DnsError:
        return None


# ---------------------------------------------------------------- report
STAGE = "Start with ~all; move to -all only after you have listed EVERY service that sends as you (marketing, CRM, invoicing, website forms) and DMARC reports look clean."
EDIT_IN_PLACE = "Edit your EXISTING record in place: fix only what is flagged and keep all your current include:/ip4:/ip6: entries. Do not replace it with a sample record."


def provider_includes(mx):
    inc = []
    for h in mx.get("hosts", []):
        for sub, i in PROVIDERS:
            if (h == sub or h.endswith("." + sub)) and i not in inc:
                inc.append(i)
    return inc


def fix_spf_new(domain, mx):
    """Fix text for a domain with NO SPF record. Never a hard -all unless the domain sends no mail."""
    if mx.get("status") == "null":
        return '%s TXT "v=spf1 -all"  (this domain declares it receives no mail; publish only if it also sends none)' % domain
    inc = provider_includes(mx)
    if inc:
        return '%s TXT "v=spf1 %s ~all"  (%s)' % (domain, " ".join(inc), STAGE)
    return ("Publish ONE TXT record at %s that starts with v=spf1, lists every service that sends mail as your domain "
            "(your mail provider's include: plus marketing/CRM/invoicing tools) and ends with ~all. %s" % (domain, STAGE))


def spf_all_fix(code, spf, mx, domain):
    """Fix text for +all / ?all / missing all. Never adds an 'all' to a record whose 'all' comes from redirect=
    (an 'all' makes receivers ignore redirect=, which would drop every sender the target authorizes)."""
    chain = spf.get("redirect_chain") or []
    target = chain[-1] if chain else None
    tight = "-all" if mx.get("status") == "null" else "~all"
    why = "This domain declares it receives no mail, so -all is safe if it also sends none" if tight == "-all" else STAGE
    if target:
        if code == "spf_no_all":
            return ("Your record uses redirect=%s, so its 'all' comes from that record. Do NOT add an 'all' to your own record: "
                    "it would make receivers ignore redirect= and drop every sender listed there. "
                    "If you control %s, end its record with ~all instead. %s" % (target, target, STAGE))
        word = "+all" if code == "spf_plus_all" else "?all"
        return ("The %s comes from the record at %s (reached through redirect=). Change it there (to %s) if you control it; "
                "do NOT add an 'all' to your own record, because that would make receivers ignore redirect=. %s" % (word, target, tight, why))
    if code == "spf_no_all":
        return "Append %s to the end of your existing record (after every include:/ip4:/ip6:). %s" % (tight, why)
    word = "+all" if code == "spf_plus_all" else "?all"
    return "In your existing record change %s to %s (keep every other entry). %s" % (word, tight, why)


def fix_dmarc_invalid(domain, dmarc):
    if isinstance(dmarc.get("record"), list):
        return "Keep exactly ONE DMARC record at _dmarc.%s: delete the others and keep the one with your intended policy. Do not lower your policy." % domain
    if dmarc.get("declared_policy"):
        return "Fix only the flagged tag(s) in your existing record and keep your current policy (p=%s). Do not replace it with a sample." % dmarc["declared_policy"]
    return '_dmarc.%s TXT "v=DMARC1; p=none; rua=mailto:dmarc-reports@%s"  (monitor-only start; use a mailbox you control)' % (domain, domain)


def clean(s):
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", "?", str(s))


def analyze(domain, resolver):
    domain = normalize_domain(domain)
    r = Counting(resolver)
    try:
        spf = analyze_spf(domain, r)
        dmarc = analyze_dmarc(domain, r)
        mx = analyze_mx(domain, r)
        dkim = analyze_dkim(domain, r)
        mta = presence("_mta-sts." + domain, r"^v=STSv1\b", r)
        tls = presence("_smtp._tls." + domain, r"^v=TLSRPTv1\b", r)
    except QueryBudget:
        raise DnsError("query budget exceeded; aborting")
    findings = []

    def add(sev, code, title, detail="", fix=""):
        findings.append(dict(severity=sev, code=code, title=title, detail=detail, fix=fix))

    no_mail = mx["status"] == "null"
    # SPF
    if spf["status"] == "missing":
        add("bad", "spf_missing", "No SPF record", "Anyone can claim to send as your domain without a published sender list.",
            fix_spf_new(domain, mx))
    elif spf["status"] == "dns_error":
        add("warn", "spf_dns_error", "Could not read SPF (DNS error)", "; ".join(spf["errors"]))
    elif isinstance(spf["record"], list):
        add("bad", "spf_multiple", "Multiple SPF records", spf["errors"][0],
            "Merge into ONE record: copy every include:/ip4:/ip6:/a/mx entry from all of them into a single v=spf1 line with one all at the end, then delete the others. " + EDIT_IN_PLACE)
    else:
        for e in spf["errors"]:
            code = "spf_too_many_lookups" if "DNS lookups; limit" in e else "spf_syntax"
            add("bad", code, "SPF problem: " + e.split(";")[0] if code == "spf_syntax" else "SPF needs more than 10 DNS lookups",
                e, "Remove unused include:/a/mx entries or replace includes with ip4:/ip6: ranges (flattening). Keep every sender you still use." if code != "spf_syntax"
                else EDIT_IN_PLACE)
        if spf["status"] == "valid":
            add("ok", "spf_valid", "SPF record is valid (%d of 10 lookups used)" % spf["lookups"], spf["record"])
        a = spf["all"]
        if a == "+all":
            add("bad", "spf_plus_all", "SPF ends in +all: authorizes the entire internet", "",
                spf_all_fix("spf_plus_all", spf, mx, domain))
        elif a == "?all":
            add("warn", "spf_neutral", "SPF ends in ?all (neutral): no protection", "",
                spf_all_fix("spf_neutral", spf, mx, domain))
        elif a == "~all":
            add("info", "spf_softfail", "SPF ends in ~all (soft fail)", "Acceptable; with an enforced DMARC policy it is fine. -all is stricter.")
        elif any("no 'all'" in w for w in spf["warnings"]) and spf["status"] == "valid":
            add("warn", "spf_no_all", "SPF has no 'all' terminator", "", spf_all_fix("spf_no_all", spf, mx, domain))
        for w in spf["warnings"]:
            if "no 'all'" not in w:
                add("warn", "spf_warning", w)
    # DMARC
    if dmarc["status"] == "missing":
        add("bad", "dmarc_missing", "No DMARC record", "Receivers have no instructions for mail that fails SPF/DKIM, and Google and Yahoo require DMARC from bulk senders (5,000+ messages a day).",
            '_dmarc.%s TXT "v=DMARC1; p=none; rua=mailto:dmarc-reports@%s"  (start at p=none, read reports, then move to quarantine, then reject)' % (domain, domain))
    elif dmarc["status"] == "dns_error":
        add("warn", "dmarc_dns_error", "Could not read DMARC (DNS error)", "; ".join(dmarc["errors"]))
    elif dmarc["status"] == "invalid":
        add("bad", "dmarc_invalid", "DMARC record is invalid and will be ignored", "; ".join(dmarc["errors"]),
            fix_dmarc_invalid(domain, dmarc))
    else:
        p = dmarc["policy"]
        pe = "none" if dmarc["pct"] == 0 else p
        if dmarc["inherited_from"]:
            add("info", "dmarc_inherited", "DMARC policy inherited from %s" % dmarc["inherited_from"],
                "No record at _dmarc.%s; receivers fall back to the organizational domain (checked up to 3 parent names, no public-suffix list)." % domain)
        if pe == "none":
            add("warn", "dmarc_p_none", "DMARC policy is p=none (monitor only)" if p == "none" else "DMARC p=%s but pct=0: nothing is enforced (monitor only)" % p,
                "Spoofed mail is not blocked.",
                "After reviewing reports, change p=none to p=quarantine, then p=reject." if p == "none" else "Raise pct in steps (10, 50, 100) while watching reports.")
        elif p == "quarantine":
            add("info", "dmarc_quarantine", "DMARC p=quarantine", "Good; p=reject is the final step once reports are clean.")
        else:
            add("ok", "dmarc_reject", "DMARC p=reject: receivers that enforce DMARC will reject mail that fails it")
        for w in dmarc["warnings"]:
            if not w.startswith("p=none"):
                add("warn", "dmarc_warning", w, "",
                    "Use mailto: URIs, e.g. rua=mailto:dmarc-reports@%s" % domain if "invalid URI" in w else
                    "Add rua=mailto:dmarc-reports@%s" % domain if "no valid rua" in w else
                    "Set sp=reject (or remove sp) once subdomain mail is covered by reports" if w.startswith("sp=") else
                    "Add p=none (or your intended policy) to the existing record" if w.startswith("p= is") else
                    "Raise to pct=100 when ready.")
    # DKIM
    if dkim["status"] == "found":
        add("ok", "dkim_found", "DKIM key found (selector: %s)" % ", ".join(s["selector"] for s in dkim["selectors"] if not s["revoked"]))
    else:
        add("info", "dkim_not_found", "No DKIM key found at %d common selectors" % dkim["checked"],
            "This does NOT prove DKIM is missing: selector names are arbitrary and cannot be discovered from DNS. Check your mail provider's admin console or a real message header (dkim=pass).")
    # MX
    if mx["status"] == "none":
        add("info", "mx_none", "No MX records", "Mail to this domain is not routed by MX (senders fall back to its A record, if any).")
    elif mx["status"] == "null":
        add("info", "mx_null", "Null MX: domain declares it does not receive mail")
    elif mx["status"] == "ok":
        add("info", "mx_ok", "MX: " + ", ".join(mx["hosts"]))
    # MTA-STS / TLS-RPT presence
    if mta:
        add("ok", "mta_sts", "MTA-STS DNS record present", "Policy file not fetched (we do not make HTTP requests to your domain).")
    elif mta is False and mx["status"] == "ok":
        add("info", "mta_sts_missing", "No MTA-STS record (optional hardening)", "", '_mta-sts.%s TXT "v=STSv1; id=YYYYMMDD01"  (also requires hosting a policy file; see RFC 8461)' % domain)
    if tls:
        add("ok", "tls_rpt", "TLS-RPT record present")
    elif tls is False and mx["status"] == "ok":
        add("info", "tls_rpt_missing", "No TLS-RPT record (optional)", "", '_smtp._tls.%s TXT "v=TLSRPTv1; rua=mailto:tls-reports@%s"' % (domain, domain))

    score, grade, notes = score_it(spf, dmarc, dkim, mta, tls, no_mail)
    return dict(domain=domain, grade=grade, score=score, notes=notes, findings=findings,
                spf=spf, dmarc=dmarc, dkim=dkim, mx=mx, mta_sts=mta, tls_rpt=tls,
                queries=r.n, scope="Public DNS records only. No scanning of your servers.")


def score_it(spf, dmarc, dkim, mta, tls, no_mail):
    s, notes = 0, []
    if spf["status"] == "valid":
        s += {"-all": 40, "~all": 35, "?all": 15, "+all": 0, None: 10}[spf["all"]]
    if dmarc["status"] == "valid":
        p = "none" if dmarc["pct"] == 0 else dmarc["policy"]
        s += {"reject": 40, "quarantine": 35, "none": 10}[p]
        if p != "none" and dmarc["pct"] < 100:
            s -= 10
        if dmarc["sp"] == "none" and p != "none" and not dmarc["inherited_from"]:
            s -= 10
        if not dmarc["rua"]:
            s -= 3
    s += 10 if dkim["status"] == "found" else 5
    s += (5 if mta else 0) + (5 if tls else 0)
    s = max(0, min(100, s))
    grade = "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "F"
    order = "FDCBA"

    def cap(g, why):
        nonlocal grade
        if order.index(grade) > order.index(g):
            grade = g
            notes.append(why)
    if spf["status"] in ("missing", "permerror") and dmarc["status"] not in ("valid", "dns_error"):
        cap("F", "no working SPF and no valid DMARC")
    if spf["all"] == "+all":
        cap("F", "SPF +all")
    if dmarc["status"] == "valid" and (dmarc["policy"] == "none" or dmarc["pct"] == 0):
        cap("C", "DMARC p=none (or pct=0) caps the grade at C")
    if dmarc["status"] not in ("valid", "dns_error"):
        cap("D", "no valid DMARC caps the grade at D")
    if spf["status"] not in ("valid", "dns_error"):
        cap("D", "no valid SPF caps the grade at D")
    return s, grade, notes


def render_text(rep):
    icon = {"ok": "[ OK ]", "warn": "[WARN]", "bad": "[FAIL]", "info": "[info]"}
    out = ["Email authentication check for %s" % rep["domain"],
           "Grade: %s (%d/100)%s" % (rep["grade"], rep["score"], ("  (" + "; ".join(rep["notes"]) + ")") if rep["notes"] else ""),
           "Checks public DNS records only. No servers were scanned or contacted.", ""]
    for f in rep["findings"]:
        out.append("%s %s" % (icon[f["severity"]], f["title"]))
        if f["detail"]:
            out.append("       %s" % f["detail"])
        if f["fix"]:
            out.append("       Fix: %s" % f["fix"])
    out += ["", "Test changes carefully: a wrong SPF/DMARC record can block your real mail.",
            "Heuristic checker; not a security audit or guarantee."]
    return "\n".join(clean(x) for x in out)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Free email-auth checker (public DNS only)")
    ap.add_argument("domain")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--resolver", choices=["cloudflare", "google"], default="cloudflare")
    a = ap.parse_args(argv)
    try:
        rep = analyze(a.domain, doh_resolver(a.resolver))
    except (ValueError, DnsError) as e:
        print("error: %s" % clean(e), file=sys.stderr)
        return 2
    print(json.dumps(rep, indent=2) if a.json else render_text(rep))
    return 0


if __name__ == "__main__":
    sys.exit(main())
