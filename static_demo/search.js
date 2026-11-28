/* Browser/Node port of evidence_assistant.search() and answer().
 * Deterministic BM25 over the saved candidate evidence; no generative model.
 * Kept in step with the Python version by test_static_demo.py (ranking parity). */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.EvidenceSearch = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";
  var FIELDS = ["asset_id", "cve_id", "vendor", "product", "vulnerability_name", "description"];

  function terms(value) {
    return String(value).toLowerCase().match(/[a-z0-9]+(?:-[a-z0-9]+)*/g) || [];
  }

  function cmp(a, b) { return a < b ? -1 : a > b ? 1 : 0; }

  function search(query, evidence, limit) {
    limit = limit || 5;
    var words = terms(query);
    if (!words.length || !evidence.length) return [];
    var docs = evidence.map(function (item) {
      return terms(FIELDS.map(function (k) { return String(item[k]); }).join(" "));
    });
    var freqs = docs.map(function (doc) {
      var m = new Map();
      doc.forEach(function (w) { m.set(w, (m.get(w) || 0) + 1); });
      return m;
    });
    var df = new Map();
    freqs.forEach(function (f) { f.forEach(function (_, w) { df.set(w, (df.get(w) || 0) + 1); }); });
    var avg = docs.reduce(function (s, d) { return s + d.length; }, 0) / docs.length;
    var unique = Array.from(new Set(words));
    var scored = [];
    evidence.forEach(function (item, i) {
      var f = freqs[i], doc = docs[i], score = 0;
      unique.forEach(function (w) {
        var count = f.get(w) || 0;
        if (!count) return;
        var n = df.get(w);
        var idf = Math.log(1 + (docs.length - n + 0.5) / (n + 0.5));
        score += idf * count * 2.2 / (count + 1.2 * (0.25 + 0.75 * doc.length / avg));
        if (terms(item.cve_id).indexOf(w) >= 0 || terms(item.asset_id).indexOf(w) >= 0) score += 3;
      });
      if (score > 0) scored.push([score, item]);
    });
    scored.sort(function (a, b) {
      return (b[0] - a[0]) || cmp(a[1].asset_id, b[1].asset_id) || cmp(a[1].cve_id, b[1].cve_id);
    });
    return scored.slice(0, limit).map(function (p) { return p[1]; });
  }

  function answer(query, evidence) {
    var results = search(query, evidence);
    return {
      query: query,
      method: "deterministic BM25 evidence retrieval; no generative model",
      answer: results.length
        ? "Product-name matches for human review; installed version and configuration have not been verified."
        : "Insufficient evidence in the saved candidate set.",
      results: results,
      limits: "Synthetic assets. CISA due dates are source fields, not this lab's deadlines. " +
              "No candidate is confirmed affected by this search."
    };
  }

  return { terms: terms, search: search, answer: answer };
});
