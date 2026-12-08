// Prints JSON of every fixture's report + domain-normalisation results, for test_parity.py to diff against Python.
const fs = require("fs"), path = require("path");
const E = require("./checker.js");
const FX = JSON.parse(fs.readFileSync(path.join(__dirname, "fixtures.json"), "utf8"));
const DOMAINS = JSON.parse(fs.readFileSync(path.join(__dirname, "parity_domains.json"), "utf8"));
(async () => {
  const out = { reports: {}, domains: {} };
  for (const fx of FX) out.reports[fx.name] = JSON.parse(JSON.stringify(await E.analyze(fx.domain, E.fixtureResolver(fx.dns))));
  for (const d of DOMAINS) { try { out.domains[d] = E.normalizeDomain(d); } catch (e) { out.domains[d] = "ERR"; } }
  process.stdout.write(JSON.stringify(out));
})();
