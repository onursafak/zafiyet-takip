"""Zafiyet takip ajanı.

Kaynakları tarar, kayıtları CVE bazında birleştirir, Türkçe kılavuz üretir ve
GitHub Pages'te yayımlanacak JSON dosyalarını yazar.

Kullanım:  python agent/main.py --out public [--previous URL_veya_dosya]
"""
import argparse
import json
import os
import sys
import time
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import http_util  # noqa: E402
import guide  # noqa: E402
from model import new_item, merge_item, now_utc, iso, parse_dt, SEVERITY_ORDER  # noqa: E402
from sources import nvd, kev, ghsa, msrc, rss  # noqa: E402

SCHEMA_VERSION = 1


def load_previous(location):
    """Önceki çalıştırmanın çıktısını (yayımdaki JSON) okur; yoksa boş döner."""
    if not location:
        return {}, None
    try:
        if location.startswith("http"):
            data = http_util.get_json(location + ("&" if "?" in location else "?") + f"t={int(time.time())}")
        else:
            with open(location, encoding="utf-8") as f:
                data = json.load(f)
    except Exception as e:  # ilk çalıştırmada 404 normaldir
        print(f"[bilgi] Önceki veri okunamadı ({e}); sıfırdan başlanıyor.")
        return {}, None
    store = {}
    for it in data.get("items", []):
        base = new_item(it["id"])
        base.update(it)
        store[it["id"]] = base
    return store, parse_dt(data.get("generated_at"))


def keep(item, now, cfg):
    if item.get("kev"):
        added = parse_dt(item.get("kev_date_added"))
        if added and added >= now - timedelta(days=cfg["kev_retention_days"]):
            return True
    ref = parse_dt(item.get("updated")) or parse_dt(item.get("published")) or parse_dt(item.get("first_seen"))
    return ref is not None and ref >= now - timedelta(days=cfg["retention_days"])


def sort_key(item):
    return item.get("published") or item.get("updated") or item.get("first_seen") or ""


def run(cfg, out_dir, previous, fetchers=None):
    now = now_utc()
    store, last_run = load_previous(previous)
    prev_ids = set(store)
    status = {}
    fetchers = fetchers or {}

    def collect(name, fn):
        t0 = time.time()
        try:
            items = fn()
            status[name] = {"ok": True, "count": len(items), "seconds": round(time.time() - t0, 1)}
            print(f"[{name}] {len(items)} kayıt")
            return items
        except Exception as e:
            status[name] = {"ok": False, "count": 0, "error": f"{type(e).__name__}: {e}"[:300]}
            print(f"[{name}] HATA: {e}")
            return []

    start, end = nvd.window(last_run, now, cfg["first_run_days"], cfg["lookback_days"])
    batches = []  # birleştirme sırası önemli: en son gelen NVD, CVSS puanında önceliklidir
    if cfg["kev"]["enabled"]:
        batches.append(collect("CISA KEV", fetchers.get("kev") or (lambda: kev.fetch(now, cfg["kev_retention_days"]))))
    if cfg["msrc"]["enabled"]:
        batches.append(collect("Microsoft MSRC", fetchers.get("msrc") or (lambda: msrc.fetch(now, cfg["msrc"]["months_back"]))))
    if cfg["ghsa"]["enabled"]:
        batches.append(collect("GitHub Advisory", fetchers.get("ghsa") or (lambda: ghsa.fetch(start, cfg["ghsa"]["type"]))))
    for feed in cfg.get("rss_feeds", []):
        fn = fetchers.get("rss:" + feed["name"]) or (lambda feed=feed: rss.fetch(feed))
        batches.append(collect(feed["name"], fn))
    if cfg["nvd"]["enabled"]:
        batches.append(collect("NVD", fetchers.get("nvd") or (lambda: nvd.fetch(start, end))))

    for batch in batches:
        for partial in batch:
            merge_item(store, partial)

    new_ids = []
    for item_id, item in store.items():
        if not item.get("first_seen"):
            item["first_seen"] = iso(now)
            if item_id not in prev_ids:
                new_ids.append(item_id)

    items = [guide.enrich(i) for i in store.values() if keep(i, now, cfg)]
    items.sort(key=sort_key, reverse=True)
    if len(items) > cfg["max_items"]:
        # kapasite aşılırsa önce KEV ve yüksek önemli kayıtları tut
        items.sort(key=lambda i: (i.get("kev"), SEVERITY_ORDER.get(i["severity"], -1), sort_key(i)), reverse=True)
        items = items[: cfg["max_items"]]
        items.sort(key=sort_key, reverse=True)

    meta = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": iso(now),
        "count": len(items),
        "new_this_run": len(new_ids),
        "kev_count": sum(1 for i in items if i.get("kev")),
        "sources": status,
    }
    data_dir = os.path.join(out_dir, "data")
    os.makedirs(data_dir, exist_ok=True)
    with open(os.path.join(data_dir, "vulns.json"), "w", encoding="utf-8") as f:
        json.dump({**meta, "items": items}, f, ensure_ascii=False, separators=(",", ":"))
    with open(os.path.join(data_dir, "meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)
    with open(os.path.join(out_dir, "index.html"), "w", encoding="utf-8") as f:
        f.write(_index_html(meta))
    print(f"Toplam {len(items)} kayıt yazıldı, {len(new_ids)} yeni.")
    return meta, items


def _index_html(meta):
    rows = "".join(
        f"<tr><td>{n}</td><td>{'✅' if s['ok'] else '❌'}</td><td>{s['count']}</td><td>{s.get('error', '')}</td></tr>"
        for n, s in meta["sources"].items()
    )
    return f"""<!DOCTYPE html><html lang="tr"><meta charset="utf-8"><title>Zafiyet Takip Verisi</title>
<body style="font-family:-apple-system,sans-serif;max-width:760px;margin:2rem auto">
<h1>Zafiyet Takip Verisi</h1><p>Son güncelleme: {meta['generated_at']} — {meta['count']} kayıt ({meta['kev_count']} KEV), bu çalıştırmada {meta['new_this_run']} yeni.</p>
<p>Uygulama adresi: <code>data/vulns.json</code></p>
<table border="1" cellpadding="6" style="border-collapse:collapse"><tr><th>Kaynak</th><th>Durum</th><th>Kayıt</th><th>Hata</th></tr>{rows}</table>
</body></html>"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="public")
    ap.add_argument("--config", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json"))
    ap.add_argument("--previous", default=os.environ.get("PREVIOUS_URL"))
    args = ap.parse_args()
    with open(args.config, encoding="utf-8") as f:
        cfg = json.load(f)
    meta, _ = run(cfg, args.out, args.previous)
    if not any(s["ok"] for s in meta["sources"].values()):
        print("Hiçbir kaynağa ulaşılamadı; yayın yapılmayacak.")
        sys.exit(1)


if __name__ == "__main__":
    main()
