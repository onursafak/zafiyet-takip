"""Bülten ve yapay zekâ katmanı testleri (ağ ve gerçek API kullanılmaz)."""
import json
import os
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import main  # noqa: E402
from ai import AI  # noqa: E402
from test_pipeline import NOW, cfg, fetchers  # noqa: E402


class FakeMessages:
    """Claude API yerine geçer; istenen şemaya göre makul JSON döndürür."""

    def __init__(self, refuse=False):
        self.calls = []
        self.refuse = refuse

    def create(self, **kw):
        self.calls.append(kw)
        schema = kw["output_config"]["format"]["schema"]["properties"]
        prompt = kw["messages"][0]["content"]
        payload = json.loads(prompt.split("<veri>\n", 1)[1].rsplit("\n</veri>", 1)[0])
        if "items" in schema:
            out = {"items": [{"id": p["id"], "title_tr": "TR: " + p["başlık"], "summary_tr": "Özet.",
                              "priority": 5 if p["türkiye_ile_ilgili"] else 3, "why_tr": "Gerekçe."} for p in payload]}
        elif "steps" in schema:
            out = {"summary_tr": "AI özeti", "priority": "Acil",
                   "steps": [{"title": "Sürümü kontrol edin", "detail": "get system status"}]}
        else:
            out = {"headline": "Bugün yoğun", "points": [{"title": "Madde", "detail": "Detay", "ref_ids": []}]}
        return SimpleNamespace(stop_reason="refusal" if self.refuse else "end_turn",
                               content=[SimpleNamespace(type="text", text=json.dumps(out, ensure_ascii=False))],
                               usage=SimpleNamespace(input_tokens=100, output_tokens=50))


def fake_ai(cache=None, refuse=False, **over):
    c = {"max_summaries_per_run": 40, "max_guides_per_run": 8, "batch_size": 8, **over}
    return AI(c, cache, client=SimpleNamespace(messages=FakeMessages(refuse)))


class BulletinTest(unittest.TestCase):
    def setUp(self):
        self.out = tempfile.mkdtemp()
        p = mock.patch.object(main, "now_utc", return_value=NOW)
        p.start()
        self.addCleanup(p.stop)
        env = mock.patch.dict(os.environ, {}, clear=False)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("ANTHROPIC_API_KEY", None)

    def read(self, name):
        with open(os.path.join(self.out, "data", name), encoding="utf-8") as f:
            return json.load(f)

    def test_template_bulletin_without_key(self):
        main.run(cfg(), self.out, None, fetchers())
        b = self.read("bulletin.json")
        self.assertFalse(b["ai"]["enabled"])
        self.assertIn("ANTHROPIC_API_KEY", b["ai"]["reason"])
        self.assertTrue(all(s["ok"] for s in b["sources"].values()), b["sources"])
        self.assertIn("CVE-2026-1001", [u["id"] for u in b["urgent"]])
        self.assertTrue(next(u for u in b["urgent"] if u["id"] == "CVE-2026-1001")["focus"])
        titles = [n["title"] for n in b["news"]]
        self.assertNotIn("Old story", titles)
        bank = next(n for n in b["news"] if "Turkish bank" in n["title"])
        self.assertTrue(bank["turkey"])
        forti = next(n for n in b["news"] if "FortiOS" in n["title"])
        self.assertEqual(forti["cves"], ["CVE-2026-1001"])
        self.assertIn("Fortinet", forti["vendors"])
        self.assertTrue(forti["focus"])
        self.assertGreater(forti["score"], next(n for n in b["news"] if "tips" in n["title"])["score"])
        kinds = {t["kind"] for t in b["threats"]}
        self.assertEqual(kinds, {"advisory", "ransomware", "ioc"})
        tr_victim = [t for t in b["threats"] if t["kind"] == "ransomware" and t["turkey"]]
        self.assertEqual(len(tr_victim), 1)
        self.assertTrue(any("lockbit5" in t["title"] and t["count"] == 2 for t in b["threats"]))
        cs = next(t for t in b["threats"] if t["kind"] == "ioc" and "Cobalt" in t["title"])
        self.assertEqual(cs["count"], 2)
        self.assertTrue(cs["turkey"])
        self.assertFalse(b["brief"]["ai"])
        self.assertTrue(b["brief"]["points"])
        self.assertNotIn("source", self.read("vulns.json")["items"][0].get("guide", {}))

    def test_ai_enriches_and_caches(self):
        f = fetchers()
        f["ai"] = ai = fake_ai()
        main.run(cfg(), self.out, None, f)
        b = self.read("bulletin.json")
        self.assertTrue(b["ai"]["enabled"])
        self.assertTrue(b["brief"]["ai"])
        self.assertTrue(all(n.get("summary_tr") for n in b["news"]))
        self.assertTrue(next(n for n in b["news"] if "Turkish bank" in n["title"])["title_tr"].startswith("TR: "))
        vulns = {v["id"]: v for v in self.read("vulns.json")["items"]}
        self.assertEqual(vulns["CVE-2026-1001"]["guide"]["source"], "ai")
        self.assertEqual(vulns["CVE-2026-1001"]["summary_tr"], "AI özeti")
        first_calls = len(ai.client.messages.calls)
        self.assertGreater(first_calls, 0)

        # İkinci çalıştırma: önceki yayın + önbellek okunur, hiçbir öğe tekrar gönderilmez
        prev = os.path.join(self.out, "prev")
        os.rename(os.path.join(self.out, "data"), prev)
        f2 = fetchers()
        with open(os.path.join(prev, "ai-cache.json"), encoding="utf-8") as fh:
            f2["ai"] = ai2 = fake_ai(json.load(fh))
        main.run(cfg(), self.out, os.path.join(prev, "vulns.json"), f2)
        self.assertEqual(len(ai2.client.messages.calls), 0)
        b2 = self.read("bulletin.json")
        self.assertTrue(all(n.get("summary_tr") for n in b2["news"]))
        self.assertEqual({v["id"]: v for v in self.read("vulns.json")["items"]}["CVE-2026-1001"]["guide"]["source"], "ai")

    def test_budget_and_refusal_fall_back(self):
        f = fetchers()
        f["ai"] = fake_ai(max_summaries_per_run=2, batch_size=2, max_guides_per_run=0)
        main.run(cfg(), self.out, None, f)
        b = self.read("bulletin.json")
        self.assertEqual(sum(1 for i in b["news"] + b["threats"] if i.get("summary_tr")), 2)
        self.assertNotEqual({v["id"]: v for v in self.read("vulns.json")["items"]}["CVE-2026-1001"]["guide"].get("source"), "ai")

        f = fetchers()
        f["ai"] = ai = fake_ai(refuse=True)
        main.run(cfg(), self.out, None, f)
        b = self.read("bulletin.json")
        self.assertFalse(b["brief"]["ai"])  # şablona düştü
        self.assertIn("refusal", " ".join(ai.stats["errors"]))


if __name__ == "__main__":
    unittest.main()
