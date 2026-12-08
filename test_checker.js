const assert = require("assert");
const fs = require("fs");
const path = require("path");
const E = require("./checker.js");
const FX = JSON.parse(fs.readFileSync(path.join(__dirname, "fixtures.json"), "utf8"));

(async () => {
  let n = 0;
  for (const fx of FX) {
    const rep = await E.analyze(fx.domain, E.fixtureResolver(fx.dns));
    const e = fx.expect, codes = rep.findings.map((f) => f.code);
    if (e.grade) assert.strictEqual(rep.grade, e.grade, fx.name + " grade " + rep.notes);
    if (e.spf) assert.strictEqual(rep.spf.status, e.spf, fx.name + " spf " + rep.spf.errors);
    if (e.dmarc) assert.strictEqual(rep.dmarc.status, e.dmarc, fx.name + " dmarc " + rep.dmarc.errors);
    if (e.lookups !== undefined) assert.strictEqual(rep.spf.lookups, e.lookups, fx.name + " lookups");
    e.codes.forEach((c) => assert(codes.includes(c), fx.name + " missing code " + c + " in " + codes));
    (e.no_codes || []).forEach((c) => assert(!codes.includes(c), fx.name + " unexpected code " + c));
    const fixes = rep.findings.map((f) => f.fix);
    (e.fix_has || []).forEach((s) => assert(fixes.some((f) => f.includes(s)), fx.name + " no fix has " + s + " in " + fixes));
    (e.fix_not || []).forEach((s) => assert(!fixes.some((f) => f.includes(s)), fx.name + " unsafe fix has " + s + " in " + fixes));
    n++;
  }
  assert.strictEqual(E.normalizeDomain("  HTTPS://Example.COM/path "), "example.com");
  for (const bad of ["", "localhost", "10.0.0.1", "a b.com", "foo.local", "-x.com", "../etc"])
    assert.throws(() => E.normalizeDomain(bad), bad);
  assert.strictEqual(E.parseTxtData('"v=spf1 ip4:1.2.3.4 " "-all"'), "v=spf1 ip4:1.2.3.4 -all");
  // query budget on runaway include chain
  let calls = 0;
  await E.analyze("evil.com", async (nm, t) => {
    calls++;
    if (nm === "evil.com") return ["v=spf1 include:i0.net -all"];
    if (/^i\d+\.net$/.test(nm)) { const k = +nm.slice(1).split(".")[0]; return ["v=spf1 include:i" + (k + 1) + ".net include:j" + (k + 1) + ".net -all"]; }
    return [];
  });
  assert(calls <= E.MAX_QUERIES, "budget " + calls);
  console.log("OK js: " + n + " fixtures + units");
})().catch((e) => { console.error(e); process.exit(1); });
