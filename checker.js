/* emailauth checker core (browser + node). Mirrors emailauth.py; shared fixtures.json keep them in sync.
   PASSIVE PUBLIC DNS ONLY via DNS-over-HTTPS. No HTTP to the target, nothing stored. */
(function (root) {
  "use strict";
  var MAX_SPF_LOOKUPS = 10, MAX_QUERIES = 60;
  var DKIM_SELECTORS = ["default","google","selector1","selector2","k1","k2","k3","s1","s2","mail","dkim","smtp","mandrill","mxvault","everlytickey1","mte1","zendesk1","zendesk2","sig1","scph1","protonmail","protonmail2","protonmail3","fm1","fm2","fm3"];
  var PROVIDERS = [["google.com","include:_spf.google.com"],["googlemail.com","include:_spf.google.com"],["protection.outlook.com","include:spf.protection.outlook.com"],["zoho.com","include:zoho.com"],["messagingengine.com","include:spf.messagingengine.com"],["protonmail.ch","include:_spf.protonmail.ch"]];
  var MECHS = ["all","include","a","mx","ptr","ip4","ip6","exists"];

  function DnsError(m) { this.message = m; this.isDnsError = true; }
  function Budget() { this.isBudget = true; }

  function parseTxtData(data) {
    var re = /"((?:[^"\\]|\\.)*)"/g, m, out = "", any = false;
    while ((m = re.exec(data))) { any = true; out += m[1].replace(/\\"/g, '"').replace(/\\\\/g, "\\"); }
    return any ? out : String(data).trim();
  }

  function dohResolver(fetchFn, provider) {
    var base = provider === "google" ? "https://dns.google/resolve" : "https://cloudflare-dns.com/dns-query";
    var types = { TXT: 16, MX: 15 };
    return async function (name, rtype) {
      var j, timer = null, opts = { headers: { accept: "application/dns-json" }, credentials: "omit", referrerPolicy: "no-referrer" };
      if (typeof AbortController !== "undefined") { var ac = new AbortController(); opts.signal = ac.signal; timer = setTimeout(function () { ac.abort(); }, 10000); }
      try {
        var r = await fetchFn(base + "?name=" + encodeURIComponent(name) + "&type=" + rtype, opts);
        if (!r.ok) throw new Error("HTTP " + r.status);
        j = await r.json();
      } catch (e) { throw new DnsError(String(e.message || e)); }
      finally { if (timer) clearTimeout(timer); }
      if (j.Status === 3) return [];
      if (j.Status !== 0) throw new DnsError("DNS status " + j.Status + " for " + name);
      return (j.Answer || []).filter(function (a) { return a.type === types[rtype]; })
        .map(function (a) { return rtype === "TXT" ? parseTxtData(a.data) : String(a.data).trim(); });
    };
  }

  function fixtureResolver(table) {
    return async function (name, rtype) {
      var v = table[name.toLowerCase().replace(/\.$/, "") + "|" + rtype];
      if (v === "SERVFAIL") throw new DnsError("SERVFAIL");
      return v ? v.slice() : [];
    };
  }

  function counting(resolver) {
    var c = { n: 0 };
    c.fn = async function (name, rtype) { c.n++; if (c.n > MAX_QUERIES) throw new Budget(); return resolver(name, rtype); };
    return c;
  }

  var LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
  function normalizeDomain(raw) {
    var d = String(raw || "").trim().toLowerCase().replace(/\.$/, "");
    d = d.replace(/^[a-z]+:\/\//, "").split("/")[0];
    if (d.indexOf("@") >= 0) d = d.split("@").pop();
    if (/[^\x00-\x7f]/.test(d)) throw new Error("international names: enter the xn-- (punycode) form");
    var labels = d.split(".");
    if (d.length > 253 || labels.length < 2 || !labels.every(function (l) { return LABEL.test(l); })) throw new Error("enter a domain like example.com");
    if (/^\d+$/.test(labels[labels.length - 1])) throw new Error("IP addresses are not accepted; enter a domain name");
    if (["local","localhost","internal","invalid","test","example"].indexOf(labels[labels.length - 1]) >= 0) throw new Error("reserved/private domain names are not accepted");
    return d;
  }

  function findSpf(txts) { return txts.filter(function (t) { return /^v=spf1(\s|$)/i.test(t.trim()); }); }

  function validIp4(ip) {
    var o = ip.split(".");
    return o.length === 4 && o.every(function (x) { return /^(0|[1-9][0-9]{0,2})$/.test(x) && +x <= 255; });
  }
  function validIp6(ip) {
    if (!/^[0-9a-fA-F:.]+$/.test(ip) || ip.split("::").length > 2 || ip.indexOf(":::") >= 0) return false;
    var s = ip, groups;
    if (s.indexOf(".") >= 0) {
      var i = s.lastIndexOf(":");
      if (i < 0 || !validIp4(s.slice(i + 1))) return false;
      s = s.slice(0, i + 1) + "0:0";
    }
    if (s.indexOf("::") >= 0) {
      var lr = s.split("::");
      groups = (lr[0] ? lr[0].split(":") : []).concat(lr[1] ? lr[1].split(":") : []);
      if (groups.length > 7) return false;
    } else {
      groups = s.split(":");
      if (groups.length !== 8) return false;
    }
    return groups.every(function (g) { return /^[0-9a-fA-F]{1,4}$/.test(g); });
  }
  function validIp(kind, val) {
    if (!val) return false;
    var p = val.split("/"), ip = p[0], cidr = p.length === 2 ? p[1] : undefined;
    if (p.length > 2) return false;
    if (kind === "ip4") {
      if (!validIp4(ip)) return false;
      return cidr === undefined || (/^[0-9]{1,2}$/.test(cidr) && +cidr <= 32);
    }
    if (!validIp6(ip)) return false;
    return cidr === undefined || (/^[0-9]{1,3}$/.test(cidr) && +cidr <= 128);
  }

  function parseSpf(record) {
    var terms = [], errors = [], seen = {}, toks = record.trim().split(/\s+/).slice(1);
    toks.forEach(function (tok) {
      var m = /^([+\-~?])?([A-Za-z][A-Za-z0-9_.\-]*)(?:([:=])([\s\S]*)|(\/[\s\S]*))?$/.exec(tok);
      if (!m) { errors.push("cannot parse term '" + tok + "'"); return; }
      var q = m[1], name = m[2].toLowerCase(), sep = m[3], val = m[4], slash = m[5];
      if (slash !== undefined) {
        if (name !== "a" && name !== "mx") { errors.push("cannot parse term '" + tok + "'"); return; }
        val = slash;
      }
      if (sep === "=") {
        if (name === "redirect" || name === "exp") {
          if (seen[name]) errors.push("modifier '" + name + "' appears more than once");
          seen[name] = true;
          if (!val) errors.push("modifier '" + name + "' has no domain");
          if (q) errors.push("modifier '" + name + "' cannot have a qualifier");
          terms.push({ q: null, name: name, value: val, kind: "mod" });
        } else terms.push({ q: null, name: name, value: val, kind: "unknown-mod" });
        return;
      }
      if (MECHS.indexOf(name) < 0) { errors.push("unknown mechanism '" + tok + "'"); return; }
      q = q || "+";
      if ((name === "include" || name === "exists") && !val) errors.push("'" + name + "' needs a domain (" + name + ":example.com)");
      if (name === "all" && sep) errors.push("'all' takes no value");
      if ((name === "ip4" || name === "ip6") && !validIp(name, val)) errors.push("invalid " + name + " address/range '" + val + "'");
      if (name === "a" || name === "mx") {
        var v = val || "", i = v.indexOf("/"), dom = i < 0 ? v : v.slice(0, i), cidr = i < 0 ? "" : v.slice(i);
        if (sep && !dom && !cidr) errors.push("'" + name + ":' has an empty domain");
        if (cidr) {
          var cm = /^(?:\/([0-9]{1,2}))?(?:\/\/([0-9]{1,3}))?$/.exec(cidr);
          if (!cm || (cm[1] && +cm[1] > 32) || (cm[2] && +cm[2] > 128)) errors.push("bad CIDR in '" + tok + "'");
        }
      }
      terms.push({ q: q, name: name, value: val === undefined ? null : val, kind: "mech" });
    });
    return { terms: terms, errors: errors };
  }

  async function analyzeSpf(domain, resolve) {
    var res = { status: "missing", record: null, lookups: 0, all: null, errors: [], warnings: [], includes: [], redirect_chain: [] };
    var txts;
    try { txts = await resolve(domain, "TXT"); } catch (e) { if (!e.isDnsError) throw e; res.status = "dns_error"; res.errors = [e.message]; return res; }
    var recs = findSpf(txts);
    if (!recs.length) return res;
    if (recs.length > 1) { res.status = "permerror"; res.record = recs; res.errors = [recs.length + " SPF records found; RFC 7208 §4.5 allows exactly one (receivers return PermError)"]; return res; }
    res.record = recs[0];
    var count = 0, aborted = false, memo = {}, temp = [], errors = res.errors;
    async function fetchSpf(target) {
      if (!Object.prototype.hasOwnProperty.call(memo, target)) {
        try { memo[target] = findSpf(await resolve(target, "TXT")); } catch (e) { if (!e.isDnsError) throw e; memo[target] = e; }
      }
      return memo[target];
    }
    // Returns this record's effective 'all' token, null if none, "?" if unknown.
    async function walk(dom, rec, depth, path, onChain) {
      var p = parseSpf(rec);
      p.errors.forEach(function (e) { errors.push(depth === 0 ? e : "in " + dom + ": " + e); });
      var own = null;
      p.terms.forEach(function (t) { if (!own && t.name === "all" && t.kind === "mech") own = t; });
      var result = own ? own.q + "all" : null;
      if (own && p.terms.some(function (t) { return t.kind === "mod" && t.name === "redirect"; })) {
        var rw = "redirect= is ignored because the record also has 'all' (RFC 7208 §6.1): receivers never follow it";
        res.warnings.push(depth === 0 ? rw : "in " + dom + ": " + rw);
      }
      for (var k = 0; k < p.terms.length; k++) {
        var t = p.terms[k], n = t.name;
        if (t.kind === "mech" && ["include", "a", "mx", "ptr", "exists"].indexOf(n) >= 0) {
          count++;
          if (n === "ptr") res.warnings.push("'ptr' is deprecated (RFC 7208 §5.5): slow, unreliable, and costs a lookup");
        }
        var isRedirect = n === "redirect" && t.kind === "mod" && !own && !!t.value;
        if (isRedirect) { count++; result = "?"; }
        if ((isRedirect || (n === "include" && t.kind === "mech" && t.value)) && t.value.indexOf("%") < 0) {
          var target = t.value.toLowerCase().replace(/\.$/, "");
          if (depth === 0 && n === "include") res.includes.push(target);
          if (count > MAX_SPF_LOOKUPS) { aborted = true; continue; }
          if (path.indexOf(target) >= 0) { errors.push("loop: " + target + " " + (n === "redirect" ? "redirects to" : "includes") + " itself (directly or through a chain)"); continue; }
          var sub = await fetchSpf(target);
          if (!Array.isArray(sub)) temp.push("could not look up " + target + ": " + sub.message + " (receivers treat this as a temporary error, not a permanent one)");
          else if (!sub.length) errors.push(n + " target " + target + " has no SPF record (PermError)");
          else if (sub.length > 1) errors.push(n + " target " + target + " has multiple SPF records (PermError)");
          else if (depth >= 10) errors.push("nesting too deep");
          else { if (isRedirect && onChain) res.redirect_chain.push(target); var r = await walk(target, sub[0], depth + 1, path.concat([target]), onChain && isRedirect); if (n === "redirect") result = r; }
        }
      }
      return result;
    }
    var final = await walk(domain, recs[0], 0, [domain], true);
    res.lookups = count;
    var top = parseSpf(recs[0]).terms;
    var ai = -1;
    top.forEach(function (t, i) { if (ai < 0 && t.name === "all" && t.kind === "mech") ai = i; });
    if (ai >= 0 && top.slice(ai + 1).some(function (t) { return t.kind === "mech"; })) res.warnings.push("mechanisms after 'all' are never evaluated");
    if (final !== null && final !== "?") res.all = final;
    else if (final === null) res.warnings.push("no 'all' at the end: unlisted senders get a neutral result");
    if (count > MAX_SPF_LOOKUPS) errors.push(count + (aborted ? "+" : "") + " DNS lookups; limit is " + MAX_SPF_LOOKUPS + " (RFC 7208 §4.6.4), receivers return PermError");
    if (errors.length) res.status = "permerror";
    else if (temp.length) { res.status = "dns_error"; res.errors = temp; }
    else res.status = "valid";
    return res;
  }

  var POLICIES = ["none", "quarantine", "reject"];
  var DMARC_URI = /^\s*mailto:[^@\s]+@[^@\s]+\.[^@\s]+(![0-9]+[kmgt]?)?\s*$/i;

  function parseDmarc(rec) {
    var tags = {}, errors = [], warnings = [], goodRua = 0;
    rec.trim().split(";").map(function (s) { return s.trim(); }).filter(Boolean).forEach(function (p, i) {
      var eq = p.indexOf("=");
      var k = (eq < 0 ? p : p.slice(0, eq)).trim().toLowerCase(), v = eq < 0 ? "" : p.slice(eq + 1).trim();
      if (eq < 0 || !k) { errors.push("malformed tag '" + p + "'"); return; }
      if (i === 0 && (k !== "v" || v !== "DMARC1")) errors.push("record must start with v=DMARC1");
      if (Object.prototype.hasOwnProperty.call(tags, k)) errors.push("duplicate tag '" + k + "'");
      tags[k] = v;
    });
    ["rua", "ruf"].forEach(function (t) {
      if (t in tags) tags[t].split(",").forEach(function (u) {
        if (DMARC_URI.test(u)) { if (t === "rua") goodRua++; }
        else warnings.push(t + " has an invalid URI '" + u.trim() + "': receivers ignore it (use mailto:name@example.com)");
      });
    });
    if (!("p" in tags) || POLICIES.indexOf(tags.p.toLowerCase()) < 0) {
      if (goodRua) {
        warnings.push("p= is " + (!("p" in tags) ? "missing" : "invalid ('" + tags.p + "')") + ": receivers treat this record as monitor-only because rua is valid (RFC 7489 §6.6.3)");
        tags.p = "none";
      } else if (!("p" in tags)) errors.push("missing required p= policy");
      else errors.push("p=" + tags.p + " is not none/quarantine/reject");
    }
    if ("sp" in tags && POLICIES.indexOf(tags.sp.toLowerCase()) < 0) errors.push("sp=" + tags.sp + " is invalid");
    if ("pct" in tags && !(/^[0-9]{1,3}$/.test(tags.pct) && +tags.pct <= 100)) errors.push("pct must be 0-100");
    ["adkim", "aspf"].forEach(function (t) { if (t in tags && ["r", "s"].indexOf(tags[t].toLowerCase()) < 0) errors.push(t + " must be r or s"); });
    return { tags: tags, errors: errors, warnings: warnings, goodRua: goodRua };
  }

  async function analyzeDmarc(domain, resolve) {
    var res = { status: "missing", record: null, policy: null, pct: 100, rua: false, errors: [], warnings: [], declared_policy: null, inherited_from: null, sp: null };
    var labels = domain.split("."), hosts = [domain];
    for (var i = 1; i < labels.length - 1 && hosts.length < 4; i++) hosts.push(labels.slice(i).join("."));
    var recs = [], found = null;
    for (var h = 0; h < hosts.length; h++) {
      var txts;
      try { txts = await resolve("_dmarc." + hosts[h], "TXT"); }
      catch (e) { if (!e.isDnsError) throw e; if (hosts[h] === domain) { res.status = "dns_error"; res.errors = [e.message]; return res; } continue; }
      recs = txts.filter(function (t) { return /^\s*v=DMARC1\s*(;|$)/i.test(t); });
      if (recs.length) { found = hosts[h]; break; }
    }
    if (!recs.length) return res;
    if (found !== domain) res.inherited_from = found;
    if (recs.length > 1) { res.status = "invalid"; res.record = recs; res.errors = ["multiple DMARC records; RFC 7489 §6.6.3 says receivers ignore them all"]; return res; }
    var p = parseDmarc(recs[0]);
    res.record = recs[0]; res.errors = p.errors; res.warnings = p.warnings;
    if (POLICIES.indexOf((p.tags.p || "").toLowerCase()) >= 0) res.declared_policy = p.tags.p.toLowerCase();
    if (p.errors.length) { res.status = "invalid"; return res; }
    res.status = "valid"; res.policy = p.tags.p.toLowerCase();
    if (found !== domain && POLICIES.indexOf((p.tags.sp || "").toLowerCase()) >= 0) res.policy = p.tags.sp.toLowerCase();
    res.sp = (p.tags.sp || "").toLowerCase() || null;
    res.pct = "pct" in p.tags ? +p.tags.pct : 100; res.rua = p.goodRua > 0;
    if (res.policy === "none") res.warnings.push("p=none only monitors; spoofed mail is still delivered");
    if (res.policy !== "none" && res.pct < 100) res.warnings.push("pct=" + res.pct + " means only that share of failing mail gets the policy");
    if (res.sp === "none" && res.policy !== "none" && found === domain) res.warnings.push("sp=none leaves every subdomain unprotected (monitor only)");
    if (!res.rua) res.warnings.push("no valid rua= address, so you will not receive aggregate reports");
    return res;
  }

  async function analyzeDkim(domain, resolve) {
    var found = [], errs = 0;
    for (var i = 0; i < DKIM_SELECTORS.length; i++) {
      var s = DKIM_SELECTORS[i];
      try {
        var txts = await resolve(s + "._domainkey." + domain, "TXT");
        txts.forEach(function (t) {
          if (/(^|;)\s*p\s*=/.test(t) || /^\s*v=DKIM1/i.test(t)) {
            var m = /(^|;)\s*p\s*=\s*([^;]*)/.exec(t);
            found.push({ selector: s, revoked: !!m && !m[2].trim() });
          }
        });
      } catch (e) { if (!e.isDnsError) throw e; errs++; }
    }
    return { status: found.some(function (f) { return !f.revoked; }) ? "found" : "not_found", selectors: found, checked: DKIM_SELECTORS.length, errors: errs };
  }

  async function analyzeMx(domain, resolve) {
    var recs;
    try { recs = await resolve(domain, "MX"); } catch (e) { if (!e.isDnsError) throw e; return { status: "dns_error", hosts: [], error: e.message }; }
    var hosts = recs.map(function (r) { var p = r.trim().split(/\s+/); return p[p.length - 1].toLowerCase().replace(/\.$/, ""); }).filter(Boolean);
    if (recs.length === 1 && recs[0].trim().split(/\s+/).pop() === ".") return { status: "null", hosts: [] };
    return { status: hosts.length ? "ok" : "none", hosts: hosts };
  }

  async function presence(name, re, resolve) {
    try { return (await resolve(name, "TXT")).some(function (t) { return re.test(t.trim()); }); }
    catch (e) { if (!e.isDnsError) throw e; return null; }
  }

  var STAGE = "Start with ~all; move to -all only after you have listed EVERY service that sends as you (marketing, CRM, invoicing, website forms) and DMARC reports look clean.";
  var EDIT_IN_PLACE = "Edit your EXISTING record in place: fix only what is flagged and keep all your current include:/ip4:/ip6: entries. Do not replace it with a sample record.";

  function providerIncludes(mx) {
    var inc = [];
    (mx.hosts || []).forEach(function (h) {
      PROVIDERS.forEach(function (p) {
        if ((h === p[0] || h.slice(-(p[0].length + 1)) === "." + p[0]) && inc.indexOf(p[1]) < 0) inc.push(p[1]);
      });
    });
    return inc;
  }

  function fixSpfNew(domain, mx) {
    if (mx.status === "null") return domain + ' TXT "v=spf1 -all"  (this domain declares it receives no mail; publish only if it also sends none)';
    var inc = providerIncludes(mx);
    if (inc.length) return domain + ' TXT "v=spf1 ' + inc.join(" ") + ' ~all"  (' + STAGE + ")";
    return "Publish ONE TXT record at " + domain + " that starts with v=spf1, lists every service that sends mail as your domain " +
      "(your mail provider's include: plus marketing/CRM/invoicing tools) and ends with ~all. " + STAGE;
  }

  function spfAllFix(code, spf, mx) {
    var chain = spf.redirect_chain || [], target = chain.length ? chain[chain.length - 1] : null;
    var tight = mx.status === "null" ? "-all" : "~all";
    var why = tight === "-all" ? "This domain declares it receives no mail, so -all is safe if it also sends none" : STAGE;
    if (target) {
      if (code === "spf_no_all") return "Your record uses redirect=" + target + ", so its 'all' comes from that record. Do NOT add an 'all' to your own record: it would make receivers ignore redirect= and drop every sender listed there. If you control " + target + ", end its record with ~all instead. " + STAGE;
      var w0 = code === "spf_plus_all" ? "+all" : "?all";
      return "The " + w0 + " comes from the record at " + target + " (reached through redirect=). Change it there (to " + tight + ") if you control it; do NOT add an 'all' to your own record, because that would make receivers ignore redirect=. " + why;
    }
    if (code === "spf_no_all") return "Append " + tight + " to the end of your existing record (after every include:/ip4:/ip6:). " + why;
    var w = code === "spf_plus_all" ? "+all" : "?all";
    return "In your existing record change " + w + " to " + tight + " (keep every other entry). " + why;
  }

  function fixDmarcInvalid(domain, dmarc) {
    if (Array.isArray(dmarc.record)) return "Keep exactly ONE DMARC record at _dmarc." + domain + ": delete the others and keep the one with your intended policy. Do not lower your policy.";
    if (dmarc.declared_policy) return "Fix only the flagged tag(s) in your existing record and keep your current policy (p=" + dmarc.declared_policy + "). Do not replace it with a sample.";
    return '_dmarc.' + domain + ' TXT "v=DMARC1; p=none; rua=mailto:dmarc-reports@' + domain + '"  (monitor-only start; use a mailbox you control)';
  }

  function scoreIt(spf, dmarc, dkim, mta, tls) {
    var s = 0, notes = [];
    if (spf.status === "valid") s += { "-all": 40, "~all": 35, "?all": 15, "+all": 0 }[spf.all] !== undefined ? { "-all": 40, "~all": 35, "?all": 15, "+all": 0 }[spf.all] : 10;
    if (dmarc.status === "valid") {
      var pe = dmarc.pct === 0 ? "none" : dmarc.policy;
      s += { reject: 40, quarantine: 35, none: 10 }[pe];
      if (pe !== "none" && dmarc.pct < 100) s -= 10;
      if (dmarc.sp === "none" && pe !== "none" && !dmarc.inherited_from) s -= 10;
      if (!dmarc.rua) s -= 3;
    }
    s += dkim.status === "found" ? 10 : 5;
    s += (mta ? 5 : 0) + (tls ? 5 : 0);
    s = Math.max(0, Math.min(100, s));
    var order = "FDCBA", grade = s >= 90 ? "A" : s >= 75 ? "B" : s >= 60 ? "C" : s >= 40 ? "D" : "F";
    function cap(g, why) { if (order.indexOf(grade) > order.indexOf(g)) { grade = g; notes.push(why); } }
    if ((spf.status === "missing" || spf.status === "permerror") && dmarc.status !== "valid" && dmarc.status !== "dns_error") cap("F", "no working SPF and no valid DMARC");
    if (spf.all === "+all") cap("F", "SPF +all");
    if (dmarc.status === "valid" && (dmarc.policy === "none" || dmarc.pct === 0)) cap("C", "DMARC p=none (or pct=0) caps the grade at C");
    if (dmarc.status !== "valid" && dmarc.status !== "dns_error") cap("D", "no valid DMARC caps the grade at D");
    if (spf.status !== "valid" && spf.status !== "dns_error") cap("D", "no valid SPF caps the grade at D");
    return { score: s, grade: grade, notes: notes };
  }

  async function analyze(rawDomain, resolver) {
    var domain = normalizeDomain(rawDomain), c = counting(resolver), r = c.fn;
    var spf, dmarc, mx, dkim, mta, tls;
    try {
      spf = await analyzeSpf(domain, r); dmarc = await analyzeDmarc(domain, r); mx = await analyzeMx(domain, r);
      dkim = await analyzeDkim(domain, r);
      mta = await presence("_mta-sts." + domain, /^v=STSv1\b/i, r); tls = await presence("_smtp._tls." + domain, /^v=TLSRPTv1\b/i, r);
    } catch (e) { if (e.isBudget) throw new DnsError("query budget exceeded; aborting"); throw e; }
    var F = [];
    function add(sev, code, title, detail, fix) { F.push({ severity: sev, code: code, title: title, detail: detail || "", fix: fix || "" }); }
    var dm = '_dmarc.' + domain + ' TXT "v=DMARC1; p=none; rua=mailto:dmarc-reports@' + domain + '"';
    if (spf.status === "missing") add("bad", "spf_missing", "No SPF record", "Anyone can claim to send as your domain without a published sender list.", fixSpfNew(domain, mx));
    else if (spf.status === "dns_error") add("warn", "spf_dns_error", "Could not read SPF (DNS error)", spf.errors.join("; "));
    else if (Array.isArray(spf.record)) add("bad", "spf_multiple", "Multiple SPF records", spf.errors[0], "Merge into ONE record: copy every include:/ip4:/ip6:/a/mx entry from all of them into a single v=spf1 line with one all at the end, then delete the others. " + EDIT_IN_PLACE);
    else {
      spf.errors.forEach(function (e) {
        var many = e.indexOf("DNS lookups; limit") >= 0;
        add("bad", many ? "spf_too_many_lookups" : "spf_syntax", many ? "SPF needs more than 10 DNS lookups" : "SPF problem: " + e.split(";")[0], e,
          many ? "Remove unused include:/a/mx entries or replace includes with ip4:/ip6: ranges (flattening). Keep every sender you still use." : EDIT_IN_PLACE);
      });
      if (spf.status === "valid") add("ok", "spf_valid", "SPF record is valid (" + spf.lookups + " of 10 lookups used)", spf.record);
      var a = spf.all;
      if (a === "+all") add("bad", "spf_plus_all", "SPF ends in +all: authorizes the entire internet", "", spfAllFix("spf_plus_all", spf, mx));
      else if (a === "?all") add("warn", "spf_neutral", "SPF ends in ?all (neutral): no protection", "", spfAllFix("spf_neutral", spf, mx));
      else if (a === "~all") add("info", "spf_softfail", "SPF ends in ~all (soft fail)", "Acceptable; with an enforced DMARC policy it is fine. -all is stricter.");
      else if (spf.warnings.some(function (w) { return w.indexOf("no 'all'") >= 0; }) && spf.status === "valid") add("warn", "spf_no_all", "SPF has no 'all' terminator", "", spfAllFix("spf_no_all", spf, mx));
      spf.warnings.forEach(function (w) { if (w.indexOf("no 'all'") < 0) add("warn", "spf_warning", w); });
    }
    if (dmarc.status === "missing") add("bad", "dmarc_missing", "No DMARC record", "Receivers have no instructions for mail that fails SPF/DKIM, and Google and Yahoo require DMARC from bulk senders (5,000+ messages a day).", dm + "  (start at p=none, read reports, then move to quarantine, then reject)");
    else if (dmarc.status === "dns_error") add("warn", "dmarc_dns_error", "Could not read DMARC (DNS error)", dmarc.errors.join("; "));
    else if (dmarc.status === "invalid") add("bad", "dmarc_invalid", "DMARC record is invalid and will be ignored", dmarc.errors.join("; "), fixDmarcInvalid(domain, dmarc));
    else {
      var pol = dmarc.policy, pe = dmarc.pct === 0 ? "none" : pol;
      if (dmarc.inherited_from) add("info", "dmarc_inherited", "DMARC policy inherited from " + dmarc.inherited_from, "No record at _dmarc." + domain + "; receivers fall back to the organizational domain (checked up to 3 parent names, no public-suffix list).");
      if (pe === "none") add("warn", "dmarc_p_none", pol === "none" ? "DMARC policy is p=none (monitor only)" : "DMARC p=" + pol + " but pct=0: nothing is enforced (monitor only)", "Spoofed mail is not blocked.",
        pol === "none" ? "After reviewing reports, change p=none to p=quarantine, then p=reject." : "Raise pct in steps (10, 50, 100) while watching reports.");
      else if (pol === "quarantine") add("info", "dmarc_quarantine", "DMARC p=quarantine", "Good; p=reject is the final step once reports are clean.");
      else add("ok", "dmarc_reject", "DMARC p=reject: receivers that enforce DMARC will reject mail that fails it");
      dmarc.warnings.forEach(function (w) {
        if (w.indexOf("p=none") === 0) return;
        add("warn", "dmarc_warning", w, "",
          w.indexOf("invalid URI") >= 0 ? "Use mailto: URIs, e.g. rua=mailto:dmarc-reports@" + domain :
          w.indexOf("no valid rua") >= 0 ? "Add rua=mailto:dmarc-reports@" + domain :
          w.indexOf("sp=") === 0 ? "Set sp=reject (or remove sp) once subdomain mail is covered by reports" :
          w.indexOf("p= is") === 0 ? "Add p=none (or your intended policy) to the existing record" :
          "Raise to pct=100 when ready.");
      });
    }
    if (dkim.status === "found") add("ok", "dkim_found", "DKIM key found (selector: " + dkim.selectors.filter(function (s) { return !s.revoked; }).map(function (s) { return s.selector; }).join(", ") + ")");
    else add("info", "dkim_not_found", "No DKIM key found at " + dkim.checked + " common selectors", "This does NOT prove DKIM is missing: selector names are arbitrary and cannot be discovered from DNS. Check your mail provider's admin console or a real message header (dkim=pass).");
    if (mx.status === "none") add("info", "mx_none", "No MX records", "Mail to this domain is not routed by MX (senders fall back to its A record, if any).");
    else if (mx.status === "null") add("info", "mx_null", "Null MX: domain declares it does not receive mail");
    else if (mx.status === "ok") add("info", "mx_ok", "MX: " + mx.hosts.join(", "));
    if (mta) add("ok", "mta_sts", "MTA-STS DNS record present", "Policy file not fetched (we do not make HTTP requests to your domain).");
    else if (mta === false && mx.status === "ok") add("info", "mta_sts_missing", "No MTA-STS record (optional hardening)", "", '_mta-sts.' + domain + ' TXT "v=STSv1; id=YYYYMMDD01"  (also requires hosting a policy file; see RFC 8461)');
    if (tls) add("ok", "tls_rpt", "TLS-RPT record present");
    else if (tls === false && mx.status === "ok") add("info", "tls_rpt_missing", "No TLS-RPT record (optional)", "", '_smtp._tls.' + domain + ' TXT "v=TLSRPTv1; rua=mailto:tls-reports@' + domain + '"');
    var sc = scoreIt(spf, dmarc, dkim, mta, tls);
    return { domain: domain, grade: sc.grade, score: sc.score, notes: sc.notes, findings: F, spf: spf, dmarc: dmarc, dkim: dkim, mx: mx, mta_sts: mta, tls_rpt: tls, queries: c.n, scope: "Public DNS records only. No scanning of your servers." };
  }

  var api = { analyze: analyze, normalizeDomain: normalizeDomain, dohResolver: dohResolver, fixtureResolver: fixtureResolver, parseTxtData: parseTxtData, MAX_QUERIES: MAX_QUERIES };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.EmailAuth = api;
})(typeof self !== "undefined" ? self : this);
