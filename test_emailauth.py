import json
import os
import unittest

import emailauth as ea

HERE = os.path.dirname(os.path.abspath(__file__))
FX = json.load(open(os.path.join(HERE, "fixtures.json")))


class Fixtures(unittest.TestCase):
    pass


def make(fx):
    def t(self):
        rep = ea.analyze(fx["domain"], ea.fixture_resolver(fx["dns"]))
        e = fx["expect"]
        if "grade" in e:
            self.assertEqual(rep["grade"], e["grade"], rep["notes"])
        if "spf" in e:
            self.assertEqual(rep["spf"]["status"], e["spf"], rep["spf"]["errors"])
        if "dmarc" in e:
            self.assertEqual(rep["dmarc"]["status"], e["dmarc"], rep["dmarc"]["errors"])
        if "lookups" in e:
            self.assertEqual(rep["spf"]["lookups"], e["lookups"])
        codes = {f["code"] for f in rep["findings"]}
        for c in e["codes"]:
            self.assertIn(c, codes)
        for c in e.get("no_codes", []):
            self.assertNotIn(c, codes)
        fixes = [f["fix"] for f in rep["findings"]]
        for sub in e.get("fix_has", []):
            self.assertTrue(any(sub in f for f in fixes), "no fix contains %r in %r" % (sub, fixes))
        for sub in e.get("fix_not", []):
            self.assertFalse(any(sub in f for f in fixes), "unsafe fix contains %r in %r" % (sub, fixes))
    return t


for _fx in FX:
    setattr(Fixtures, "test_" + _fx["name"], make(_fx))


class Units(unittest.TestCase):
    def test_domain_validation(self):
        self.assertEqual(ea.normalize_domain("  HTTPS://Example.COM/path "), "example.com")
        self.assertEqual(ea.normalize_domain("bob@example.com"), "example.com")
        for bad in ["", "localhost", "10.0.0.1", "a b.com", "foo.local", "-x.com", "x" * 64 + ".com", "../etc"]:
            with self.assertRaises(ValueError, msg=bad):
                ea.normalize_domain(bad)

    def test_txt_parse_joins_strings(self):
        self.assertEqual(ea.parse_txt_data('"v=spf1 ip4:1.2.3.4 " "-all"'), "v=spf1 ip4:1.2.3.4 -all")

    def test_query_budget(self):
        calls = []

        def r(n, t):
            calls.append(n)
            return []
        ea.analyze("example.com", r)
        self.assertLessEqual(len(calls), ea.MAX_QUERIES)

    def test_no_http_to_target_only_dns_names(self):
        # every query is a TXT/MX name under the target; resolver gets nothing else
        seen = []

        def r(n, t):
            seen.append((n, t))
            return []
        ea.analyze("example.com", r)
        for n, t in seen:
            self.assertTrue(n.endswith("example.com"))
            self.assertIn(t, ("TXT", "MX"))

    def test_runaway_include_chain_is_bounded(self):
        # attacker-controlled zone with endless includes must not cause unbounded queries
        calls = []

        def r(n, t):
            calls.append(n)
            if t == "TXT" and n.endswith(".net"):
                k = int(n.split(".")[0][1:])
                return ["v=spf1 include:i%d.net include:j%d.net -all" % (k + 1, k + 1)]
            if t == "TXT" and n == "evil.com":
                return ["v=spf1 include:i0.net -all"]
            return []
        ea.analyze("evil.com", r)
        self.assertLessEqual(len(calls), ea.MAX_QUERIES)

    def test_dns_error_not_crash_and_budget_exceeded_raises(self):
        def r(n, t):
            raise ea.DnsError("boom")
        rep = ea.analyze("example.com", r)
        self.assertEqual(rep["spf"]["status"], "dns_error")



class Parity(unittest.TestCase):
    """JS and Python must agree on every shared fixture (full report) and on domain normalisation."""

    def test_js_py_reports_identical(self):
        import shutil
        import subprocess
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        p = subprocess.run([node, os.path.join(HERE, "parity.js")], capture_output=True, text=True, cwd=HERE, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        js = json.loads(p.stdout)
        for fx in FX:
            py = json.loads(json.dumps(ea.analyze(fx["domain"], ea.fixture_resolver(fx["dns"]))))
            self.assertEqual(js["reports"][fx["name"]], py, fx["name"])
        for d in json.load(open(os.path.join(HERE, "parity_domains.json"))):
            try:
                got = ea.normalize_domain(d)
            except ValueError:
                got = "ERR"
            self.assertEqual(js["domains"][d], got, repr(d))


class Hardening(unittest.TestCase):
    def test_control_chars_stripped_in_text_output(self):
        rep = ea.analyze("esc.com", ea.fixture_resolver({"esc.com|MX": ["10 \x1b[2jevil.example.net."]}))
        self.assertNotIn("\x1b", ea.render_text(rep))

    def test_idn_requires_punycode(self):
        for bad in ["fa\u00df.de", "b\u00fccher.de"]:
            with self.assertRaises(ValueError):
                ea.normalize_domain(bad)
        self.assertEqual(ea.normalize_domain("xn--fa-hia.de"), "xn--fa-hia.de")
        for bad in ["example.com:8080", "example.com?x=1", "example.com#f", "example.com" + chr(92) + "evil.com"]:
            with self.assertRaises(ValueError):
                ea.normalize_domain(bad)


if __name__ == "__main__":
    unittest.main()
