(function () {
  "use strict";
  var form = document.getElementById("f"), out = document.getElementById("out"), st = document.getElementById("status");
  var busy = false;
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; }
  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    if (busy) return;
    busy = true; out.textContent = ""; st.textContent = "Checking public DNS records (up to 60 lookups)...";
    try {
      var rep = await EmailAuth.analyze(document.getElementById("d").value, EmailAuth.dohResolver(window.fetch.bind(window)));
      st.textContent = "Done. " + rep.queries + " public DNS lookups. Nothing stored.";
      var g = el("div", "grade", "Grade " + rep.grade); out.appendChild(g);
      out.appendChild(el("p", "small", rep.score + "/100 for " + rep.domain + (rep.notes.length ? " (" + rep.notes.join("; ") + ")" : "")));
      rep.findings.forEach(function (f) {
        var d = el("div", "f " + f.severity);
        d.appendChild(el("strong", "", f.title));
        if (f.detail) d.appendChild(el("div", "small", f.detail));
        if (f.fix) { var p = el("div", "", "Fix: "); p.appendChild(el("code", "", f.fix)); d.appendChild(p); }
        out.appendChild(d);
      });
      out.appendChild(el("p", "small", "Test any change before you publish it. A wrong SPF or DMARC record can block your real mail."));
    } catch (e) { st.textContent = "Error: " + (e.message || e); }
    busy = false;
  });
})();
