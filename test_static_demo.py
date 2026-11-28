"""The public demo must stay read-only, locked down by CSP, and rank like the Python search."""

import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from build_static_demo import SCRIPT, STYLE, build, sha256_source
from evidence_assistant import load_evidence, search

ROOT = Path(__file__).resolve().parent
QUERIES = ["SonicWall authentication", "remote code execution", "LAB-004", "CVE-2026-97229",
           "injection", "cisco ios", "privilege escalation windows", "zzzz-no-match", "-", "",
           "auth bypass vpn firewall", "lab-001 lab-002",
           # These four change order if the +3 ID boost drifts between the two ports.
           "LAB-003 SonicWall", "LAB-004 remote code execution", "CVE-2026-118527 SonicWall",
           "lab-003 authentication bypass"]


def built_page(evidence=None):
    with tempfile.TemporaryDirectory() as tmp:
        return build(tmp, evidence=evidence).read_text(encoding="utf-8")


class StaticDemo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.page = built_page()

    def test_read_only(self):
        self.assertNotIn("action='/decide'", self.page)
        self.assertNotIn("name='token'", self.page)
        self.assertNotIn("method='post'", self.page)
        self.assertIn("id='search-form'", self.page)
        self.assertEqual(self.page.count("<details class='candidate'"), 7)

    def test_csp_pins_every_inline_script_and_style(self):
        csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', self.page).group(1)
        for part in ("default-src 'none'", "img-src 'none'", "base-uri 'none'", "form-action 'none'"):
            self.assertIn(part, csp)
        scripts, styles = SCRIPT.findall(self.page), STYLE.findall(self.page)
        self.assertEqual(len(scripts), 3)  # status filter, search.js, glue.js
        for source in scripts + styles:
            self.assertIn(sha256_source(source), csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertLess(self.page.index("Content-Security-Policy"), self.page.index("<style>"))

    def test_embedded_evidence_is_exactly_the_validated_evidence(self):
        raw = re.search(r'<script type="application/json" id="evidence">(.*?)</script>', self.page, re.S).group(1)
        self.assertEqual(json.loads(raw), load_evidence())

    def test_hostile_source_text_stays_inert(self):
        evidence = [dict(row) for row in load_evidence()]
        evidence[0]["description"] = "</script><script>steal()</script><!--"
        page = built_page(evidence)
        self.assertNotIn("<script>steal()", page)
        self.assertNotIn("</script><script>steal", page)
        raw = re.search(r'<script type="application/json" id="evidence">(.*?)</script>', page, re.S).group(1)
        self.assertEqual(json.loads(raw)[0]["description"], evidence[0]["description"])


@unittest.skipUnless(shutil.which("node"), "node is needed for the browser-search parity check")
class SearchParity(unittest.TestCase):
    def test_javascript_ranks_like_python(self):
        evidence = load_evidence()
        script = (f"const s=require({json.dumps(str(ROOT / 'static_demo' / 'search.js'))});"
                  "const [ev,qs]=JSON.parse(require('fs').readFileSync(0,'utf8'));"
                  "console.log(JSON.stringify(qs.map(q=>s.search(q,ev).map(r=>r.asset_id+'/'+r.cve_id))));")
        out = subprocess.run(["node", "-e", script], input=json.dumps([evidence, QUERIES]),
                             capture_output=True, text=True, encoding="utf-8", check=True).stdout
        js = json.loads(out)
        py = [[r["asset_id"] + "/" + r["cve_id"] for r in search(q, evidence)] for q in QUERIES]
        self.assertEqual(js, py)
        self.assertTrue(any(py), "the query set should return at least one hit")


if __name__ == "__main__":
    unittest.main()
