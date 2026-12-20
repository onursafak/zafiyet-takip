"""Uygulama içi "Bülten": Acil (KEV/kritik) · Gündem (haberler) · Tehdit istihbaratı.

Çıktı: data/bulletin.json. Önceki yayındaki öğeler (ve yapay zekâ özetleri) korunur,
böylece her saat yalnızca yeni öğeler işlenir.
"""
import os
import re
import time
from datetime import timedelta

from model import parse_dt, iso, SEVERITY_ORDER
from sources import news, threat

SCHEMA_VERSION = 1
HOT_WORDS = re.compile(r"zero[- ]day|0-day|actively exploited|exploited in the wild|ransomware|breach|data leak|"
                       r"sıfırıncı gün|aktif olarak istismar|fidye|veri sızıntısı|emergency|acil", re.I)


def _collect(status, name, fn):
    t0 = time.time()
    try:
        items = fn()
        status[name] = {"ok": True, "count": len(items), "seconds": round(time.time() - t0, 1)}
        print(f"[bülten:{name}] {len(items)} öğe")
        return items
    except Exception as e:
        status[name] = {"ok": False, "count": 0, "error": f"{type(e).__name__}: {e}"[:300]}
        print(f"[bülten:{name}] HATA: {e}")
        return []


def heuristic_priority(it, focus_vendors, hot_cves):
    """Yapay zekâ yokken (veya henüz özetlenmemişken) kullanılan basit puan (1-5)."""
    score = 2
    blob = f"{it.get('title')} {it.get('description') or ''}"
    if it.get("turkey"):
        score += 2
    if it.get("focus"):
        score += 1
    if set(it.get("cves", [])) & hot_cves:
        score += 1
    if HOT_WORDS.search(blob):
        score += 1
    if it.get("kind") == "advisory":
        score += 1
    return max(1, min(5, score))


def _rank(it):
    return (it.get("priority") or it.get("score") or 0, it.get("published") or "")


def urgent_from_vulns(vulns, now, cfg, focus_vendors):
    days = cfg.get("urgent_days", 7)
    crit_days = cfg.get("critical_days", 3)
    since, crit_since = now - timedelta(days=days), now - timedelta(days=crit_days)
    out = []
    for v in vulns:
        kev_added = parse_dt(v.get("kev_date_added"))
        pub = parse_dt(v.get("published")) or parse_dt(v.get("first_seen"))
        hot = (v.get("kev") and kev_added and kev_added >= since) or \
              (v.get("exploited") and pub and pub >= since) or \
              (v.get("severity") == "CRITICAL" and pub and pub >= crit_since)
        if hot:
            out.append(v)
    out.sort(key=lambda v: (bool(v.get("kev") or v.get("exploited")),
                            bool(set(v.get("vendors", [])) & focus_vendors),
                            SEVERITY_ORDER.get(v.get("severity"), -1),
                            v.get("kev_date_added") or v.get("published") or ""), reverse=True)
    return out[: cfg.get("max_urgent", 25)]


def _urgent_entry(v, focus_vendors):
    link = next((p["url"] for p in v.get("patches", []) if p["type"] in ("patch", "kb", "advisory")), None)
    return {
        "id": v["id"], "title": v.get("title"), "summary_tr": v.get("summary_tr"),
        "severity": v.get("severity"), "cvss": v.get("cvss"), "kev": v.get("kev", False),
        "exploited": v.get("exploited", False), "ransomware": v.get("ransomware", False),
        "vendors": v.get("vendors", [])[:4], "products": v.get("products", [])[:4],
        "published": v.get("published"), "kev_date_added": v.get("kev_date_added"),
        "kev_due_date": v.get("kev_due_date"), "link": link,
        "priority_tr": (v.get("guide") or {}).get("priority"),
        "ai_guide": (v.get("guide") or {}).get("source") == "ai",
        "focus": bool(set(v.get("vendors", [])) & focus_vendors),
    }


def _template_brief(urgent, news_items, threats, now):
    pts = []
    day = now - timedelta(hours=24)
    new_kev = [u for u in urgent if u.get("kev") and (parse_dt(u.get("kev_date_added")) or now) >= day - timedelta(hours=24)]
    if new_kev:
        names = ", ".join(f"{u['id']} ({(u.get('vendors') or ['?'])[0]})" for u in new_kev[:3])
        pts.append({"title": f"{len(new_kev)} yeni aktif istismar edilen açık (CISA KEV)",
                    "detail": f"Öne çıkanlar: {names}. Bu ürünleri kullanıyorsanız 24-72 saat içinde yamalayın.",
                    "ref_ids": [u["id"] for u in new_kev[:5]]})
    crit = [u for u in urgent if u.get("severity") == "CRITICAL" and not u.get("kev")]
    if crit:
        pts.append({"title": f"{len(crit)} yeni kritik açık",
                    "detail": "En yenisi: " + (crit[0].get("title") or crit[0]["id"]),
                    "ref_ids": [u["id"] for u in crit[:5]]})
    focus = [u for u in urgent if u.get("focus")]
    if focus:
        pts.append({"title": "Takip ettiğiniz üreticilerde acil açık var",
                    "detail": ", ".join(sorted({(u.get('vendors') or ['?'])[0] for u in focus}))[:300],
                    "ref_ids": [u["id"] for u in focus[:5]]})
    for it in [i for i in news_items + threats if i.get("turkey")][:2]:
        pts.append({"title": "Türkiye ile ilgili: " + (it.get("title_tr") or it["title"])[:120],
                    "detail": (it.get("summary_tr") or it.get("description") or it["source"])[:300], "ref_ids": [it["id"]]})
    for it in news_items[:5]:
        if len(pts) >= 5:
            break
        if any(it["id"] in p["ref_ids"] for p in pts):
            continue
        pts.append({"title": (it.get("title_tr") or it["title"])[:140],
                    "detail": (it.get("summary_tr") or it.get("description") or it["source"])[:300], "ref_ids": [it["id"]]})
    headline = (f"Son 7 günde {sum(1 for u in urgent if u.get('kev'))} aktif istismar edilen ve "
                f"{sum(1 for u in urgent if u.get('severity') == 'CRITICAL')} kritik açık takipte.")
    return {"headline": headline, "points": pts[:5], "ai": False}


def build(cfg, vulns, previous, now, ai, fetchers=None):
    """vulns: zenginleştirilmiş zafiyet listesi (acil olanların kılavuzu burada AI ile güncellenebilir).
    previous: önceki bulletin.json içeriği (dict) veya None."""
    bcfg = cfg.get("bulletin", {})
    fetchers = fetchers or {}
    status = {}
    focus_vendors = set(bcfg.get("focus_vendors", []))
    extra_vendors = list(focus_vendors)

    collected = []
    for feed in bcfg.get("news_feeds", []) + bcfg.get("advisory_feeds", []):
        if feed.get("enabled", True) is False:
            continue
        fn = fetchers.get("news:" + feed["name"]) or (lambda feed=feed: news.fetch(feed, extra_vendors))
        collected += _collect(status, feed["name"], fn)

    rw = bcfg.get("ransomware_live", {})
    if rw.get("enabled", True):
        collected += _collect(status, "ransomware.live", fetchers.get("ransomware") or (lambda: threat.fetch_ransomware(rw, now)))
    tf_key = os.environ.get("ABUSECH_AUTH_KEY")
    if fetchers.get("threatfox") or tf_key:
        collected += _collect(status, "ThreatFox", fetchers.get("threatfox") or (lambda: threat.fetch_threatfox(tf_key, now)))
    otx_key = os.environ.get("OTX_API_KEY")
    if fetchers.get("otx") or otx_key:
        collected += _collect(status, "AlienVault OTX", fetchers.get("otx") or (lambda: threat.fetch_otx(otx_key, now)))

    # önceki yayınla birleştir (yapay zekâ alanları korunur)
    store = {it["id"]: it for it in (previous or {}).get("news", []) + (previous or {}).get("threats", [])}
    for it in collected:
        old = store.get(it["id"])
        if old:
            for k in ("title_tr", "summary_tr", "priority", "why_tr", "ai"):
                if old.get(k) is not None and it.get(k) is None:
                    it[k] = old[k]
        store[it["id"]] = it

    keep_since = now - timedelta(days=bcfg.get("retention_days", 4))
    seen_titles = set()
    items = []
    for it in sorted(store.values(), key=lambda i: i.get("published") or "", reverse=True):
        d = parse_dt(it.get("published"))
        if d and d < keep_since:
            continue
        if d and d > now + timedelta(hours=2):  # gelecek tarihli (hatalı) girdi
            it["published"] = iso(now)
        key = re.sub(r"\W+", "", (it.get("title") or "").lower())[:80]
        if key in seen_titles:
            continue
        seen_titles.add(key)
        it["focus"] = bool(set(it.get("vendors", [])) & focus_vendors)
        items.append(it)

    hot_cves = {v["id"] for v in vulns if v.get("kev") or v.get("exploited")}
    # Yapay zekâ özetleri: önce Türkiye/ürün ilgili ve en yeniler (bütçe sınırlı)
    items.sort(key=lambda i: (bool(i.get("turkey")), bool(i.get("focus")), i.get("published") or ""), reverse=True)
    ai.summarize(items, ", ".join(sorted(focus_vendors)))
    for it in items:
        it["score"] = heuristic_priority(it, focus_vendors, hot_cves)

    news_items = sorted([i for i in items if i["kind"] == "news"], key=_rank, reverse=True)[: bcfg.get("max_news", 60)]
    threats = sorted([i for i in items if i["kind"] != "news"], key=_rank, reverse=True)[: bcfg.get("max_threats", 60)]

    urgent_vulns = urgent_from_vulns(vulns, now, bcfg, focus_vendors)
    urgent_ids = {v["id"] for v in urgent_vulns}
    for v in vulns:
        if v["id"] in urgent_ids:
            ai.guide(v)
        else:
            ai.apply_cached_guide(v)
    urgent = [_urgent_entry(v, focus_vendors) for v in urgent_vulns]

    # günün özeti: öğe kümesi değişince ve en geç brief_hours saatte bir yenilenir
    slot = int(now.timestamp() // (3600 * bcfg.get("brief_hours", 6)))
    top = urgent[:10] + news_items[:12] + threats[:8]
    key = f"{slot}:" + ",".join(sorted(i["id"] for i in top))
    context = {
        "acil": [{k: u.get(k) for k in ("id", "title", "severity", "kev", "vendors", "focus", "kev_date_added")} for u in urgent[:10]],
        "gündem": [{"id": i["id"], "başlık": i.get("title"), "özet": (i.get("summary_tr") or i.get("description") or "")[:300],
                    "türkiye": i.get("turkey"), "öncelik": i.get("priority") or i.get("score")} for i in news_items[:12]],
        "tehdit": [{"id": i["id"], "başlık": i.get("title"), "kaynak": i.get("source"), "türkiye": i.get("turkey")} for i in threats[:8]],
        "takip_edilen_üreticiler": sorted(focus_vendors),
    }
    brief = (ai.brief(context, key) if (urgent or news_items or threats) else None) or _template_brief(urgent, news_items, threats, now)
    brief["generated_at"] = iso(now)

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": iso(now),
        "brief": brief,
        "urgent": urgent,
        "news": news_items,
        "threats": threats,
        "ai": ai.meta(),
        "sources": status,
    }
