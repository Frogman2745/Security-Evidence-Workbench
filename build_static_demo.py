"""Build the read-only public demo (GitHub Pages) from the same renderer as the local app.

    python build_static_demo.py            # writes site/index.html and site/.nojekyll

The page has no decision form and no session token; search runs in the browser
(static_demo/search.js, a port of evidence_assistant.search). A Content-Security-
Policy pins every inline script and the stylesheet by SHA-256, so nothing else can
run on the page, and it makes no network requests of its own.
"""

import argparse
import base64
import csv
import hashlib
import json
import re
from pathlib import Path

from evidence_assistant import CANDIDATES, load_evidence
from ui import render_page

ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static_demo"
SCRIPT = re.compile(r"<script>(.*?)</script>", re.S)
STYLE = re.compile(r"<style>(.*?)</style>", re.S)


def sha256_source(text):
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"


def load_candidates(path=CANDIDATES):
    """Same order as the local server: high criticality first, newest first, then asset."""
    with Path(path).open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    rows.sort(key=lambda r: r["asset_id"])
    rows.sort(key=lambda r: r["date_added"], reverse=True)
    rows.sort(key=lambda r: 0 if r["business_criticality"] == "high" else 1)
    return rows


def json_for_script(data):
    """JSON that cannot close or open a tag inside a <script> data block."""
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    return text.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")


def build_page(evidence=None, candidates=None):
    evidence = load_evidence() if evidence is None else evidence
    candidates = load_candidates() if candidates is None else candidates
    page = render_page(candidates, [], evidence, None, "", "", read_only=True).decode("utf-8")
    scripts = (f"<script type=\"application/json\" id=\"evidence\">{json_for_script(evidence)}</script>"
               f"<script>{(STATIC / 'search.js').read_text(encoding='utf-8')}</script>"
               f"<script>{(STATIC / 'glue.js').read_text(encoding='utf-8')}</script>")
    if not page.endswith("</html>"):
        raise ValueError("Unexpected page shape: cannot place scripts.")
    page = page[:-len("</html>")] + scripts + "</html>"
    hashes = " ".join(sha256_source(s) for s in SCRIPT.findall(page))
    styles = " ".join(sha256_source(s) for s in STYLE.findall(page))
    csp = (f"default-src 'none'; style-src {styles}; script-src {hashes}; img-src 'none'; "
           "base-uri 'none'; form-action 'none'")
    marker = "<meta charset='utf-8'>"
    if marker not in page:
        raise ValueError("Unexpected page shape: no charset meta.")
    return page.replace(marker, marker + f"<meta http-equiv=\"Content-Security-Policy\" content=\"{csp}\">", 1)


def build(out_dir="site", evidence=None, candidates=None):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    # newline="" keeps bytes exactly as hashed; Windows newline translation would break the CSP hashes.
    with (out / "index.html").open("w", encoding="utf-8", newline="") as handle:
        handle.write(build_page(evidence, candidates))
    (out / ".nojekyll").write_text("", encoding="utf-8")
    return out / "index.html"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default=str(ROOT / "site"), help="output folder (default: site/)")
    print(f"Wrote {build(parser.parse_args().out)}")


if __name__ == "__main__":
    main()
