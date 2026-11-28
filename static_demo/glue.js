/* Wires the read-only search form to EvidenceSearch. Renders with textContent only:
 * source descriptions are untrusted text and must never become markup. */
(function () {
  "use strict";
  var evidence = JSON.parse(document.getElementById("evidence").textContent);
  var form = document.getElementById("search-form");
  var input = document.getElementById("search-q");
  var out = document.getElementById("search-results");

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function render(query) {
    out.replaceChildren();
    if (!query) return;
    var result = EvidenceSearch.answer(query, evidence);
    var box = el("div", "results");
    box.appendChild(el("strong", "", result.answer));
    if (!result.results.length) box.appendChild(el("p", "empty", "No supported match in the saved candidate set."));
    result.results.forEach(function (item) {
      var row = el("div", "result");
      row.appendChild(el("b", "", item.asset_id + " · " + item.cve_id));
      row.appendChild(el("p", "", item.vulnerability_name));
      row.appendChild(el("small", "", item.description));
      var src = el("p");
      var link = el("a", "", "CISA catalog");
      link.href = item.source_url;
      src.appendChild(link);
      src.appendChild(document.createTextNode(" · Snapshot SHA-256 "));
      src.appendChild(el("span", "mono", item.source_sha256.slice(0, 16) + "…"));
      row.appendChild(src);
      box.appendChild(row);
    });
    box.appendChild(el("small", "", result.limits));
    out.appendChild(box);
  }

  function run(query) {
    query = String(query || "").slice(0, 200).trim();
    input.value = query;
    var url = new URL(window.location.href);
    if (query) url.searchParams.set("q", query); else url.searchParams.delete("q");
    window.history.replaceState(null, "", url);
    render(query);
  }

  form.addEventListener("submit", function (event) {
    event.preventDefault();
    run(input.value);
  });
  run(new URLSearchParams(window.location.search).get("q"));
})();
