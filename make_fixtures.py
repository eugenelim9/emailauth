"""Regenerates fixtures.json (fake DNS zones + expected results). Run: python make_fixtures.py"""
import json
import os

fx = []


def add(name, dom, dns, expect):
    fx.append(dict(name=name, domain=dom, dns=dns, expect=expect))


dk = "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GN"
add("good", "good.com", {
    "good.com|TXT": ["v=spf1 include:_spf.google.com -all"],
    "_spf.google.com|TXT": ["v=spf1 ip4:35.190.247.0/24 ip4:64.233.160.0/19 ~all"],
    "_dmarc.good.com|TXT": ["v=DMARC1; p=reject; rua=mailto:r@good.com"],
    "google._domainkey.good.com|TXT": [dk],
    "good.com|MX": ["1 aspmx.l.google.com."],
    "_mta-sts.good.com|TXT": ["v=STSv1; id=20240101"],
    "_smtp._tls.good.com|TXT": ["v=TLSRPTv1; rua=mailto:t@good.com"]},
    dict(grade="A", spf="valid", dmarc="valid", codes=["spf_valid", "dmarc_reject", "dkim_found", "mta_sts", "tls_rpt"], lookups=1))
add("missing", "nothing.com", {"nothing.com|MX": ["10 mail.nothing.com."]},
    dict(grade="F", spf="missing", dmarc="missing", codes=["spf_missing", "dmarc_missing", "dkim_not_found"], lookups=0))
add("multiple_spf", "multi.com", {
    "multi.com|TXT": ["v=spf1 include:a.net -all", "v=spf1 mx -all"],
    "_dmarc.multi.com|TXT": ["v=DMARC1; p=reject"]},
    dict(grade="D", spf="permerror", dmarc="valid", codes=["spf_multiple"], lookups=0))
inc = {"i%d.net|TXT" % n: ["v=spf1 ip4:192.0.2.%d -all" % n] for n in range(1, 12)}
add("too_many_lookups", "many.com", dict({
    "many.com|TXT": ["v=spf1 " + " ".join("include:i%d.net" % n for n in range(1, 12)) + " -all"],
    "_dmarc.many.com|TXT": ["v=DMARC1; p=quarantine; rua=mailto:a@many.com"]}, **inc),
    dict(grade="D", spf="permerror", dmarc="valid", codes=["spf_too_many_lookups"], lookups=11))
add("nested_lookups", "nest.com", {
    "nest.com|TXT": ["v=spf1 include:a.net mx a -all"],
    "a.net|TXT": ["v=spf1 include:b.net include:c.net a mx ptr -all"],
    "b.net|TXT": ["v=spf1 a mx -all"],
    "c.net|TXT": ["v=spf1 a mx exists:%{i}.x.net -all"],
    "_dmarc.nest.com|TXT": ["v=DMARC1; p=reject; rua=mailto:a@nest.com"]},
    dict(grade="D", spf="permerror", dmarc="valid", codes=["spf_too_many_lookups"], lookups=13))
add("exactly_10", "ten.com", {
    "ten.com|TXT": ["v=spf1 a mx include:x.net a mx a mx a mx a -all"],
    "x.net|TXT": ["v=spf1 ip4:192.0.2.1 -all"],
    "_dmarc.ten.com|TXT": ["v=DMARC1; p=reject; rua=mailto:a@ten.com"]},
    dict(spf="valid", dmarc="valid", codes=["spf_valid"], lookups=10))
add("p_none", "pnone.com", {
    "pnone.com|TXT": ["v=spf1 -all"], "_dmarc.pnone.com|TXT": ["v=DMARC1; p=none"],
    "s1._domainkey.pnone.com|TXT": [dk]},
    dict(grade="D", spf="valid", dmarc="valid", codes=["dmarc_p_none", "dmarc_warning"], lookups=0))
add("p_none_with_rua", "pnone2.com", {
    "pnone2.com|TXT": ["v=spf1 -all"], "_dmarc.pnone2.com|TXT": ["v=DMARC1; p=none; rua=mailto:a@pnone2.com"],
    "s1._domainkey.pnone2.com|TXT": [dk]},
    dict(grade="C", spf="valid", dmarc="valid", codes=["dmarc_p_none"], lookups=0))
add("bad_spf_syntax", "bad.com", {
    "bad.com|TXT": ["v=spf1 ip4:999.1.1.1 includ:foo.com -al"],
    "_dmarc.bad.com|TXT": ["v=DMARC1; p=reject"]},
    dict(grade="D", spf="permerror", dmarc="valid", codes=["spf_syntax"], lookups=0))
add("bad_dmarc", "baddm.com", {
    "baddm.com|TXT": ["v=spf1 -all"], "_dmarc.baddm.com|TXT": ["v=DMARC1; p=rejct; pct=200"]},
    dict(grade="D", spf="valid", dmarc="invalid", codes=["dmarc_invalid"], lookups=0))
add("plus_all", "open.com", {
    "open.com|TXT": ["v=spf1 +all"],
    "_dmarc.open.com|TXT": ["v=DMARC1; p=reject; rua=mailto:a@open.com"]},
    dict(grade="F", spf="valid", dmarc="valid", codes=["spf_plus_all"], lookups=0))
add("include_missing", "inc.com", {
    "inc.com|TXT": ["v=spf1 include:gone.example.net -all"],
    "_dmarc.inc.com|TXT": ["v=DMARC1; p=reject"]},
    dict(grade="D", spf="permerror", dmarc="valid", codes=["spf_syntax"], lookups=1))
add("include_loop", "loop.com", {
    "loop.com|TXT": ["v=spf1 include:a.net -all"], "a.net|TXT": ["v=spf1 include:loop.com -all"],
    "_dmarc.loop.com|TXT": ["v=DMARC1; p=reject"]},
    dict(spf="permerror", dmarc="valid", codes=["spf_syntax"]))
add("multiple_dmarc", "md.com", {
    "md.com|TXT": ["v=spf1 -all"], "_dmarc.md.com|TXT": ["v=DMARC1; p=none", "v=DMARC1; p=reject"]},
    dict(grade="D", spf="valid", dmarc="invalid", codes=["dmarc_invalid"]))
add("spf_servfail", "sf.com", {
    "sf.com|TXT": "SERVFAIL", "_dmarc.sf.com|TXT": ["v=DMARC1; p=reject; rua=mailto:a@sf.com"]},
    dict(spf="dns_error", dmarc="valid", codes=["spf_dns_error"]))
add("null_mx_non_sender", "nomail.com", {
    "nomail.com|TXT": ["v=spf1 -all"], "nomail.com|MX": ["0 ."],
    "_dmarc.nomail.com|TXT": ["v=DMARC1; p=reject; rua=mailto:a@nomail.com"]},
    dict(spf="valid", dmarc="valid", codes=["mx_null"], lookups=0))
add("case_and_pct", "case.com", {
    "case.com|TXT": ["V=SPF1 -ALL", "google-site-verification=abc"],
    "_dmarc.case.com|TXT": ["v=DMARC1;p=quarantine;pct=50;rua=mailto:a@case.com"]},
    dict(spf="valid", dmarc="valid", codes=["spf_valid", "dmarc_quarantine", "dmarc_warning"], lookups=0))
add("not_spf_lookalike", "la.com", {"la.com|TXT": ["v=spf10 -all", "spf2.0/pra include:x"]},
    dict(spf="missing", dmarc="missing", codes=["spf_missing"]))
add("revoked_dkim", "rev.com", {
    "rev.com|TXT": ["v=spf1 -all"], "default._domainkey.rev.com|TXT": ["v=DKIM1; p="]},
    dict(spf="valid", codes=["dkim_not_found"]))


# ---- regression fixtures for interrogator t_6fa6a8c7 (each reproduces a probe) ----
def zone(dom, spf=None, dmarc="v=DMARC1; p=reject; rua=mailto:a@%s", mx=None, extra=None):
    z = {}
    if spf is not None:
        z[dom + "|TXT"] = [spf] if isinstance(spf, str) else spf
    if dmarc:
        z["_dmarc." + dom + "|TXT"] = [dmarc % dom if "%s" in dmarc else dmarc]
    if mx:
        z[dom + "|MX"] = mx
    z.update(extra or {})
    return z


add("hi1_mx_cidr_only", "cidr.com", zone("cidr.com", "v=spf1 mx/24 a/24 a//64 mx/24//64 -all"),
    dict(spf="valid", dmarc="valid", lookups=4, codes=["spf_valid"], no_codes=["spf_syntax"]))
add("hi1_cidr_bad", "cidrbad.com", zone("cidrbad.com", "v=spf1 mx/33 a//129 -all"),
    dict(spf="permerror", codes=["spf_syntax"]))
add("hi2_include_twice", "twice.com", zone("twice.com", "v=spf1 include:c.net include:c.net -all",
    extra={"c.net|TXT": ["v=spf1 ip4:192.0.2.1 -all"]}),
    dict(spf="valid", dmarc="valid", lookups=2, codes=["spf_valid"], no_codes=["spf_syntax"]))
add("hi2_include_diamond", "diamond.com", zone("diamond.com", "v=spf1 include:a.net include:b.net -all",
    extra={"a.net|TXT": ["v=spf1 include:c.net -all"], "b.net|TXT": ["v=spf1 include:c.net -all"],
           "c.net|TXT": ["v=spf1 ip4:192.0.2.1 -all"]}),
    dict(spf="valid", lookups=4, codes=["spf_valid"], no_codes=["spf_syntax"]))
add("hi3_rua_no_mailto", "ruamt.com", zone("ruamt.com", "v=spf1 -all", dmarc="v=DMARC1; p=reject; rua=dmarc@ruamt.com"),
    dict(dmarc="valid", codes=["dmarc_reject", "dmarc_warning"], no_codes=["dmarc_invalid"], fix_not=["p=none"]))
add("hi3_ruf_https", "rufh.com", zone("rufh.com", "v=spf1 -all", dmarc="v=DMARC1; p=quarantine; rua=mailto:a@rufh.com; ruf=https://x.example/r"),
    dict(dmarc="valid", codes=["dmarc_quarantine", "dmarc_warning"], no_codes=["dmarc_invalid"]))
add("hi3_no_p_valid_rua", "nop.com", zone("nop.com", "v=spf1 -all", dmarc="v=DMARC1; rua=mailto:a@nop.com"),
    dict(dmarc="valid", codes=["dmarc_p_none", "dmarc_warning"], no_codes=["dmarc_invalid"]))
add("hi3_invalid_keeps_policy", "keep.com", zone("keep.com", "v=spf1 -all", dmarc="v=DMARC1; p=reject; pct=200"),
    dict(dmarc="invalid", codes=["dmarc_invalid"], fix_has=["keep your current policy (p=reject)"], fix_not=["p=none"]))
add("hi4_no_spf_unknown_mx", "unk.com", zone("unk.com", None, mx=["10 mail.unk.com."]),
    dict(spf="missing", codes=["spf_missing"], fix_has=["~all", "EVERY service"], fix_not=["YOUR-MAIL-PROVIDER", 'v=spf1 -all']))
add("hi4_no_spf_google", "gg.com", zone("gg.com", None, mx=["1 aspmx.l.google.com."]),
    dict(spf="missing", codes=["spf_missing"], fix_has=['v=spf1 include:_spf.google.com ~all'], fix_not=['-all"']))
add("hi4_mx_suffix_spoof", "spoof.com", zone("spoof.com", None, mx=["10 google.com.attacker.net."]),
    dict(spf="missing", codes=["spf_missing"], fix_not=["_spf.google.com"]))
add("hi4_null_mx_no_spf", "nullm.com", zone("nullm.com", None, mx=["0 ."]),
    dict(spf="missing", codes=["spf_missing", "mx_null"], fix_has=['v=spf1 -all"'], fix_not=["YOUR-MAIL-PROVIDER"]))
add("hi4_syntax_fix_edits_in_place", "synfix.com", zone("synfix.com", "v=spf1 ip4:192.0.2.1 include:foo.net bogus -all",
    extra={"foo.net|TXT": ["v=spf1 ip4:192.0.2.9 -all"]}),
    dict(spf="permerror", codes=["spf_syntax"], fix_has=["EXISTING record in place"], fix_not=["YOUR-MAIL-PROVIDER", "TXT \"v=spf1"]))
add("hi4_multiple_spf_merge", "msp.com", zone("msp.com", ["v=spf1 include:a.net -all", "v=spf1 mx -all"]),
    dict(spf="permerror", codes=["spf_multiple"], fix_has=["Merge into ONE record"], fix_not=["YOUR-MAIL-PROVIDER", "TXT \"v=spf1"]))
add("hi4_neutral_all_staged", "neu.com", zone("neu.com", "v=spf1 ip4:192.0.2.1 ?all"),
    dict(spf="valid", codes=["spf_neutral"], fix_has=["~all", "EVERY service"]))
add("hi4_plus_all_no_hard_fail", "pa.com", zone("pa.com", "v=spf1 ip4:192.0.2.1 +all"),
    dict(spf="valid", grade="F", codes=["spf_plus_all"], fix_not=['-all"', "YOUR-MAIL-PROVIDER"]))
add("hi4_dmarc_missing_p_none_first", "dmm.com", zone("dmm.com", "v=spf1 -all", dmarc=None),
    dict(dmarc="missing", codes=["dmarc_missing"], fix_has=["p=none"], fix_not=["p=reject", "p=quarantine;"]))
# ---- MEDIUM / LOW ----
add("med5_redirect_only", "redir.com", zone("redir.com", "v=spf1 redirect=_spf.redir.net",
    extra={"_spf.redir.net|TXT": ["v=spf1 ip4:192.0.2.1 -all"]}),
    dict(spf="valid", lookups=1, codes=["spf_valid"], no_codes=["spf_no_all"]))
add("med6_subdomain_inherits", "www.sub.com", {"www.sub.com|TXT": ["v=spf1 -all"],
    "_dmarc.sub.com|TXT": ["v=DMARC1; p=reject; rua=mailto:a@sub.com"]},
    dict(dmarc="valid", codes=["dmarc_inherited", "dmarc_reject"], no_codes=["dmarc_missing"]))
add("med6_subdomain_sp", "www.sp.com", {"www.sp.com|TXT": ["v=spf1 -all"],
    "_dmarc.sp.com|TXT": ["v=DMARC1; p=reject; sp=quarantine; rua=mailto:a@sp.com"]},
    dict(dmarc="valid", codes=["dmarc_inherited", "dmarc_quarantine"]))
add("med7_pct_zero", "pct0.com", zone("pct0.com", "v=spf1 -all", dmarc="v=DMARC1; p=reject; pct=0; rua=mailto:a@pct0.com"),
    dict(dmarc="valid", grade="D", codes=["dmarc_p_none"], no_codes=["dmarc_reject"]))
add("med7_sp_none", "spn.com", zone("spn.com", "v=spf1 -all", dmarc="v=DMARC1; p=reject; sp=none; rua=mailto:a@spn.com"),
    dict(dmarc="valid", grade="B", codes=["dmarc_reject", "dmarc_warning"]))
add("med7_a_cidr_999", "a999.com", zone("a999.com", "v=spf1 a:host.a999.com/99 -all"),
    dict(spf="permerror", codes=["spf_syntax"]))
big = {"big.com|TXT": ["v=spf1 " + " ".join("include:n%d.net" % k for k in range(1, 13)) + " -all"]}
for k in range(1, 13):
    big["n%d.net|TXT" % k] = ["v=spf1 include:m%d.net -all" % k]
    big["m%d.net|TXT" % k] = ["v=spf1 ip4:192.0.2.%d -all" % k]
big["_dmarc.big.com|TXT"] = ["v=DMARC1; p=reject; rua=mailto:a@big.com"]
add("med8_big_tree_reports_not_aborts", "big.com", big,
    dict(spf="permerror", dmarc="valid", codes=["spf_too_many_lookups"]))
add("med8_include_servfail_is_temp", "tmp.com", zone("tmp.com", "v=spf1 include:flaky.net -all", extra={"flaky.net|TXT": "SERVFAIL"}),
    dict(spf="dns_error", codes=["spf_dns_error"]))
add("med9_ip4_leading_zero", "lz.com", zone("lz.com", "v=spf1 ip4:01.2.3.4 -all"), dict(spf="permerror", codes=["spf_syntax"]))
add("med9_ip4_netmask", "nm.com", zone("nm.com", "v=spf1 ip4:1.2.3.0/255.255.255.0 -all"), dict(spf="permerror", codes=["spf_syntax"]))
add("med9_ip6_9_groups", "g9.com", zone("g9.com", "v=spf1 ip6:1:2:3:4:5:6:7:8:9 -all"), dict(spf="permerror", codes=["spf_syntax"]))
add("med9_ip6_ok_forms", "ok6.com", zone("ok6.com", "v=spf1 ip6:2001:db8::/32 ip6:::1 ip6:1:2:3:4:5:6:1.2.3.4 ip6:fe80::1/128 -all"),
    dict(spf="valid", codes=["spf_valid"]))
add("med9_pct_superscript", "sup.com", zone("sup.com", "v=spf1 -all", dmarc="v=DMARC1; p=reject; pct=\u00b2"),
    dict(dmarc="invalid", codes=["dmarc_invalid"]))
add("med9_mech_after_all_with_redirect", "aar.com", zone("aar.com", "v=spf1 -all include:foo.net redirect=bar.net",
    extra={"foo.net|TXT": ["v=spf1 -all"]}),
    dict(spf="valid", codes=["spf_warning"]))

# --- interrogator re-check t_02e8b2cc
add("rc1_redirect_no_all_fix_keeps_redirect", "rd.com", zone("rd.com", "v=spf1 redirect=_spf.rd.net", extra={"_spf.rd.net|TXT": ["v=spf1 ip4:192.0.2.1"]}),
    dict(spf="valid", codes=["spf_no_all"], fix_has=["redirect=_spf.rd.net", "Do NOT add an 'all'"], fix_not=["Append ~all", "Append -all"]))
add("rc1_redirect_target_plus_all_fix_points_at_target", "rp.com", zone("rp.com", "v=spf1 redirect=_spf.rp.net", extra={"_spf.rp.net|TXT": ["v=spf1 ip4:192.0.2.1 +all"]}),
    dict(spf="valid", codes=["spf_plus_all"], fix_has=["record at _spf.rp.net", "do NOT add an 'all'"], fix_not=["In your existing record change"]))
add("rc2_redirect_ignored_when_all_present", "ri.com", zone("ri.com", "v=spf1 -all redirect=b.net", extra={"b.net|TXT": ["v=spf1 ip4:192.0.2.1 -all"]}),
    dict(spf="valid", codes=["spf_warning"], fix_has=[]))
add("rc3_null_mx_plus_all_gets_hard_fail_fix", "nm2.com", zone("nm2.com", "v=spf1 +all", extra={"nm2.com|MX": ["0 ."]}),
    dict(spf="valid", codes=["spf_plus_all"], fix_has=["change +all to -all"], fix_not=["to ~all"]))
add("rc3_redirect_loop_says_redirects", "rl.com", zone("rl.com", "v=spf1 redirect=rl.com"),
    dict(spf="permerror", codes=["spf_syntax"]))

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures.json"), "w") as f:
    json.dump(fx, f, indent=1)
print(len(fx), "fixtures")
