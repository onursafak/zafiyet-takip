"""Çevrimdışı testler: örnek kaynak verileriyle tüm hattı çalıştırır.

Çalıştırma:  python -m unittest discover -s agent/tests
"""
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import main  # noqa: E402
import model  # noqa: E402
from sources import nvd, kev, ghsa, msrc, rss, news, threat  # noqa: E402

FIX = os.path.join(HERE, "fixtures")
NOW = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)


def fx(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as f:
        return f.read()


def cfg():
    with open(os.path.join(os.path.dirname(HERE), "config.json"), encoding="utf-8") as f:
        c = json.load(f)
    c["rss_feeds"] = [{"name": "Fortinet", "vendor": "Fortinet", "url": "x"}]
    b = c["bulletin"]
    b["news_feeds"] = [{"name": "Haber", "url": "x"}]
    b["advisory_feeds"] = [{"name": "USOM", "kind": "advisory", "turkey": True, "url": "x"}]
    b["focus_vendors"] = ["Fortinet"]
    return c


def msrc_get(url, headers=None):
    return json.loads(fx("msrc_updates.json" if url.endswith("/updates") else "msrc_doc.json"))


def fetchers():
    return {
        "nvd": lambda: nvd.fetch(NOW, NOW, get_json=lambda u, h=None: json.loads(fx("nvd.json"))),
        "kev": lambda: kev.fetch(NOW, 365, get_json=lambda u, h=None: json.loads(fx("kev.json"))),
        "ghsa": lambda: ghsa.fetch(NOW, get_json_h=lambda u, h=None: (json.loads(fx("ghsa.json")), {})),
        "msrc": lambda: msrc.fetch(NOW, 2, get_json=msrc_get),
        "rss:Fortinet": lambda: rss.fetch({"name": "Fortinet", "vendor": "Fortinet", "url": "x"}, get_text=lambda u: fx("fortinet.xml")),
        "news:Haber": lambda: news.fetch({"name": "Haber", "url": "x"}, ["Fortinet"], get_text=lambda u: fx("news.xml")),
        "news:USOM": lambda: news.fetch({"name": "USOM", "kind": "advisory", "turkey": True, "url": "x"}, get_text=lambda u: fx("usom.xml")),
        "ransomware": lambda: threat.fetch_ransomware({"days": 3}, NOW, get_json=lambda u: json.loads(fx("ransomware.json"))),
        "threatfox": lambda: threat.fetch_threatfox("k", NOW, post_json=lambda b: json.loads(fx("threatfox.json"))),
    }


class PipelineTest(unittest.TestCase):
    def setUp(self):
        self.out = tempfile.mkdtemp()
        p = mock.patch.object(main, "now_utc", return_value=NOW)
        p.start()
        self.addCleanup(p.stop)

    def run_once(self, previous=None):
        meta, items = main.run(cfg(), self.out, previous, fetchers())
        return meta, {i["id"]: i for i in items}

    def test_merge_and_guide(self):
        meta, items = self.run_once()
        self.assertTrue(all(s["ok"] for s in meta["sources"].values()), meta["sources"])

        forti = items["CVE-2026-1001"]
        self.assertTrue(forti["kev"])
        self.assertTrue(forti["ransomware"])
        self.assertEqual(forti["severity"], "CRITICAL")
        self.assertEqual(forti["cvss"], 9.8)
        self.assertIn("Fortinet", forti["vendors"])
        self.assertEqual(set(forti["sources"]), {"CISA KEV", "Fortinet", "NVD"})
        self.assertEqual(len([p for p in forti["patches"] if "FG-IR-26-100" in p["url"]]), 1)
        self.assertEqual(forti["guide"]["priority"], "Acil")
        self.assertIn("get system status", json.dumps(forti["guide"], ensure_ascii=False))
        self.assertIn("heap tabanlı", forti["summary_tr"])
        self.assertTrue(any(a["versions"] == ">= 7.4.0, < 7.4.8" for a in forti["affected"]))

        npm = items["CVE-2026-1002"]
        self.assertEqual(npm["cvss"], 8.1)  # NVD'de puan yok, GHSA puanı korunur
        self.assertEqual(npm["fixed_versions"][0]["version"], "2.3.1")
        self.assertIn("npm install examplelib@2.3.1", json.dumps(npm["guide"], ensure_ascii=False))

        win = items["CVE-2026-2001"]
        self.assertTrue(win["exploited"])
        self.assertFalse(win["kev"])
        self.assertEqual(win["severity"], "HIGH")
        self.assertIn("KB5050001", [p["title"] for p in win["patches"]])
        self.assertIn("Windows Server 2022", win["products"])
        self.assertIn("Get-HotFix", json.dumps(win["guide"], ensure_ascii=False))

        self.assertIn("FG-IR-26-101", items)  # CVE'siz bülten
        self.assertNotIn("CVE-2019-0001", items)  # eski KEV kaydı saklama süresi dışında

    def test_incremental_run_keeps_first_seen(self):
        self.run_once()
        path = os.path.join(self.out, "data", "vulns.json")
        prev_copy = os.path.join(self.out, "prev.json")
        os.replace(path, prev_copy)
        meta, items = self.run_once(prev_copy)
        self.assertEqual(meta["new_this_run"], 0)
        self.assertEqual(items["CVE-2026-1001"]["first_seen"], model.iso(NOW))
        self.assertEqual(items["CVE-2026-1001"]["sources"].count("NVD"), 1)

    def test_source_failure_is_isolated(self):
        f = fetchers()
        f["nvd"] = lambda: (_ for _ in ()).throw(RuntimeError("ağ yok"))
        meta, items = main.run(cfg(), self.out, None, f)
        self.assertFalse(meta["sources"]["NVD"]["ok"])
        self.assertIn("CVE-2026-1001", {i["id"] for i in items})


if __name__ == "__main__":
    unittest.main()
